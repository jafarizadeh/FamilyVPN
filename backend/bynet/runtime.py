"""Opt-in per-device Xray processes with durable stats and independent leases.

Only loopback listeners. No shell, systemd, firewall, routing or installed state.
The local Xray gRPC stats interface has no remote authentication; it is reachable
only from the trusted local user boundary and never from the VPN inbound.
"""
from concurrent.futures import ThreadPoolExecutor
import base64
import binascii
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

from . import private
from .errors import Error, require, unavailable
from .guard import MAX_LEASE, EXPIRED
from .state import MAX_BYTES, MAX_DEVICES

POLL_INTERVAL = 1.0
STATS_TIMEOUT = .75
PARALLEL_STATS = 4
# Deny all non-public IPv4, all IPv6, the configured public ingress, and UDP
# to LAN after DNS resolution. No geodata downloads or home routing changes.
DENIED = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
          "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
          "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/0"]
EMAIL = "device@bynet.invalid"


def config(settings, row, *, lab_ports=()):
    inbound, api = settings.port_start + row["slot"], settings.api_port_start + row["slot"]
    rules = [{"type": "field", "inboundTag": ["management"], "outboundTag": "api"}]
    # Only the disposable lab supplies this argument. Runtime file/CLI cannot.
    if lab_ports:
        require(all(type(p) is int and 1024 <= p <= 65535 for p in lab_ports))
        rules.append({"type": "field", "inboundTag": ["device"], "ip": ["127.0.0.1/32"],
                      "port": ",".join(map(str, lab_ports)), "outboundTag": "direct"})
    # Clients resolve names through their tunnelled DoH resolver. Reject domain
    # destinations here so a second DNS lookup cannot rebind into management.
    rules.append({"type": "field", "inboundTag": ["device"], "domain": ["regexp:.*"], "outboundTag": "block"})
    rules.append({"type": "field", "inboundTag": ["device"], "ip": DENIED + [settings.server + "/32"], "outboundTag": "block"})
    rules.append({"type": "field", "inboundTag": ["device"], "ip": ["0.0.0.0/0"], "outboundTag": "direct"})
    rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "block"})
    freedom_settings = {"domainStrategy": "UseIPv4"}
    if lab_ports:
        # Xray also checks VLESS destinations at the final dial. Only the
        # disposable lab can allow these exact loopback echo destinations.
        freedom_settings["finalRules"] = [{"action": "allow", "network": "tcp,udp",
                                           "ip": ["127.0.0.1/32"],
                                           "port": ",".join(map(str, lab_ports))}]
    return {"log": {"loglevel": "none"},
            "api": {"tag": "api", "services": ["StatsService"]}, "stats": {},
            "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}},
            "inbounds": [
                {"tag": "device", "listen": "127.0.0.1", "port": inbound, "protocol": "vless",
                 "settings": {"clients": [{"id": row["transport_id"], "email": EMAIL, "level": 0}], "decryption": "none"},
                 "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
                     "minVersion": "1.2", "certificates": [{"certificateFile": settings.certificate_file, "keyFile": settings.key_file}]}}},
                {"tag": "management", "listen": "127.0.0.1", "port": api, "protocol": "dokodemo-door",
                 "settings": {"address": "127.0.0.1"}}],
            "outbounds": [{"tag": "block", "protocol": "blackhole"},
                          {"tag": "direct", "protocol": "freedom", "settings": freedom_settings}],
            "routing": {"domainStrategy": "AsIs", "rules": rules}}


def checked(command, timeout=5):
    # Bound output while reading, not after communicate() has buffered it all.
    # Diagnostics can contain operational values; never retain stderr.
    try:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            try:
                deadline = time.monotonic() + timeout
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise unavailable()
                        chunk = os.read(process.stdout.fileno(), min(8192, 65537 - len(output)))
                        if not chunk:
                            break
                        output.extend(chunk)
                        require(len(output) <= 65536, "unavailable", "Engine operation unavailable.", 503)
                result = process.wait(timeout=max(.001, deadline - time.monotonic()))
                require(result == 0, "unavailable", "Engine operation unavailable.", 503)
                return output.decode("utf-8")
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise unavailable() from None


def certificate_chain(value):
    """Strict bounded PEM framing; OpenSSL subsequently validates each X.509."""
    require(isinstance(value, str) and len(value) <= 16384,
            "unavailable", "TLS configuration unavailable.", 503)
    pattern = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----")
    certificates, offset = [], 0
    for match in pattern.finditer(value):
        require(not value[offset:match.start()].strip(" \t\r\n") and len(certificates) < 8,
                "unavailable", "TLS configuration unavailable.", 503)
        encoded = match[1].replace("\r", "").replace("\n", "")
        try:
            der = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            raise unavailable() from None
        # Reject appended DER objects/data that OpenSSL's PEM reader can ignore.
        require(len(der) >= 4 and der[0] == 0x30 and der[1] in (0x81, 0x82),
                "unavailable", "TLS configuration unavailable.", 503)
        size_bytes = der[1] & 0x7f
        require(len(der) == 2 + size_bytes + int.from_bytes(der[2:2 + size_bytes], "big")
                and base64.b64encode(der).decode("ascii") == encoded,
                "unavailable", "TLS configuration unavailable.", 503)
        pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(
            encoded[i:i + 64] for i in range(0, len(encoded), 64)) + "\n-----END CERTIFICATE-----\n"
        require(pem not in certificates, "unavailable", "TLS configuration unavailable.", 503)
        certificates.append(pem)
        offset = match.end()
    require(certificates and not value[offset:].strip(" \t\r\n"),
            "unavailable", "TLS configuration unavailable.", 503)
    return certificates


def tls_preflight(settings, root):
    """Offline identity, validity, chain and key checks. Never fetch issuers."""
    trust = getattr(settings, "tls_trust", "private_ca")
    require(trust in ("private_ca", "system"), "unavailable", "TLS configuration unavailable.", 503)
    certificates = certificate_chain(private.read(settings.certificate_file, limit=16384))
    private.read(settings.key_file, limit=16384)
    paths = []
    for index, pem in enumerate(certificates):
        path = root / f"certificate-{index}.pem"
        private.write_new(path, pem)
        checked(["openssl", "x509", "-in", str(path), "-noout"])
        paths.append(path)
    command = ["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", settings.server_name]
    if trust == "private_ca":
        private.write_new(root / "ca.pem", "".join(certificate_chain(settings.ca_pem)))
        command += ["-CAfile", str(root / "ca.pem"), "-no-CApath", "-no-CAstore"]
    # In system mode OpenSSL uses its default OS trust store. The supplied
    # intermediates (even a supplied self-signed root) never become anchors.
    if len(certificates) > 1:
        private.write_new(root / "intermediates.pem", "".join(certificates[1:]))
        command += ["-untrusted", str(root / "intermediates.pem")]
    checked(command + [str(paths[0])])
    cert_pub = checked(["openssl", "x509", "-in", str(paths[0]), "-pubkey", "-noout"])
    key_pub = checked(["openssl", "pkey", "-in", settings.key_file, "-pubout"])
    require(cert_pub == key_pub, "unavailable", "TLS configuration unavailable.", 503)


def stats(binary, port):
    # reset=false preserves high-water counters over repeated and failed polls.
    text = checked([binary, "api", "statsquery", "--server=127.0.0.1:" + str(port),
                    "-pattern", "user>>>", "-reset=false"], timeout=STATS_TIMEOUT)
    try:
        value = private.decode(text)
        require(set(value) <= {"stat"})
        entries = value.get("stat", [])
        require(isinstance(entries, list) and len(entries) <= 2)
        counts = {}
        for entry in entries:
            require(isinstance(entry, dict) and set(entry) <= {"name", "value"} and isinstance(entry.get("name"), str))
            name = entry["name"]
            require(name in (f"user>>>{EMAIL}>>>traffic>>>uplink", f"user>>>{EMAIL}>>>traffic>>>downlink") and name not in counts)
            raw = entry.get("value", 0)
            require(type(raw) is int or isinstance(raw, str) and re.fullmatch(r"[0-9]{1,19}", raw) is not None)
            number = int(raw)
            require(0 <= number <= MAX_BYTES)
            counts[name] = number
        return tuple(counts.get(f"user>>>{EMAIL}>>>traffic>>>{direction}", 0) for direction in ("uplink", "downlink"))
    except (ValueError, TypeError, Error):
        raise unavailable() from None


def probe_listener_port(port):
    """Permit closed TCP sessions, while rejecting an existing listener."""
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        # bind alone with REUSEADDR does not establish exclusive listening.
        # Never use REUSEPORT: another live listener must remain unavailable.
        sock.listen(1)


class Worker:
    def __init__(self, binary, path, *, lease=MAX_LEASE - .25):
        self.process = subprocess.Popen([sys.executable, "-m", "backend.bynet.guard", binary,
                                         "run", "-config", str(path)], stdin=subprocess.PIPE,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        cwd=Path(__file__).resolve().parents[2], start_new_session=True)
        self.deadline = 0.0
        self.scheduled_expiry = None
        try:
            self.renew(lease)
        except BaseException:
            self.stop()  # This object may never be returned to the controller.
            raise

    def alive(self):
        return self.process.poll() is None and time.monotonic() < self.deadline

    def expired(self, now):
        if self.scheduled_expiry is None or now < self.scheduled_expiry or time.monotonic() < self.deadline:
            return False
        try:
            self.process.wait(timeout=.5)
        except subprocess.TimeoutExpired:
            return False
        return self.process.returncode == EXPIRED

    def renew(self, seconds):
        require(self.process.poll() is None and 0 < seconds < MAX_LEASE, "unavailable", "Worker unavailable.", 503)
        self.deadline = time.monotonic() + seconds
        try:
            self.process.stdin.write(struct.pack("!d", self.deadline))
            self.process.stdin.flush()
        except (BrokenPipeError, OSError):
            raise unavailable() from None

    def stop(self):
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            # The guard's Xray child has kernel parent-death SIGKILL installed.
            self.process.kill()
            self.process.wait(timeout=1)


class Controller:
    def __init__(self, store, settings, *, lab_ports=(), admission_socket=None,
                 admission_ingress_uid=None, admission_gid=None):
        self.store, self.settings, self.lab_ports = store, settings, tuple(lab_ports)
        self.workers = {}
        self.stop_event = threading.Event()
        self.lock_fd = None
        self.temp = None
        self.pool = None
        self.ready = False
        self.next_slot = 0
        self.retry_after = {}
        options = (admission_socket, admission_ingress_uid, admission_gid)
        require(all(v is None for v in options) or all(v is not None for v in options),
                "configuration", "All admission options are required together.")
        self.admission_options = options if admission_socket is not None else None
        self.admission = None
        if self.admission_options:
            from .admission import configuration
            configuration(*options)
            require(not self.lab_ports, "configuration", "Gated admission requires the ingress-only data path.")

    def start(self):
        require(sys.platform.startswith("linux"), "unavailable", "Runtime requires Linux process lifetime enforcement.", 503)
        lockpath = self.store.root / "runtime.lock"
        self.lock_fd = os.open(lockpath, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            self.store._check_file(lockpath)
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, Error):
            os.close(self.lock_fd)
            self.lock_fd = None
            raise Error("runtime_busy", "Runtime is already owned or lock is unsafe.", 409) from None
        try:
            binary = Path(self.settings.xray_binary)
            info = binary.stat()
            require(binary.is_absolute() and not binary.is_symlink() and stat.S_ISREG(info.st_mode)
                    and info.st_uid in (0, os.geteuid()) and not stat.S_IMODE(info.st_mode) & 0o6022)
            try:
                capabilities = os.getxattr(binary, "security.capability")
            except OSError as exc:
                import errno
                if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
                    raise unavailable() from None
                capabilities = b""
            require(not capabilities, "unavailable", "Privileged engine executables are not supported.", 503)
            version = checked([str(binary), "version"])
            require(re.match(r"Xray " + re.escape(self.settings.xray_version) + r"(?:\s|$)", version) is not None,
                    "unavailable", "Configured Xray version is unavailable.", 503)
            # Verify server identity, trust and key matching; no TLS downgrade.
            self.temp = tempfile.TemporaryDirectory(prefix="runtime-", dir=self.store.root)
            root = Path(self.temp.name)
            tls_preflight(self.settings, root)
            # A prior controller can leave guards alive only for MAX_LEASE+.25.
            # No persisted PID is ever trusted. Wait out leases before resetting.
            if any(row["current_epoch"] for row in self.store.runtime_rows()):
                self.stop_event.wait(MAX_LEASE + 1)
                if self.admission_options:
                    self.store.recover(gated=True)
                else:
                    self.store.recover()
            if self.admission_options:
                from .admission import Server
                from .state import Store
                # The gate owns a separate connection for its entire lifetime.
                self.admission = Server(*self.admission_options,
                                        lambda: Store(self.store.root, clock=self.store.clock,
                                                      monotonic=self.store.monotonic,
                                                      boot_id=lambda: self.store._clock_boot_id),
                                        self.settings.port_start, self.settings.fingerprint(), reclaim_stale=True)
                self.admission.start()
            self.pool = ThreadPoolExecutor(max_workers=PARALLEL_STATS)
            self.ready = True
        except BaseException:
            self.close()
            raise

    def _seconds(self, row, now):
        seconds = MAX_LEASE - .25
        expiry = self.store.expiry(row)
        if expiry is not None:
            seconds = min(seconds, expiry - now)
        # If first traffic arrives immediately, duration is still lease-bounded.
        if row["activated_at"] is None and row["validity_seconds"] is not None:
            seconds = min(seconds, row["validity_seconds"])
        return seconds

    def _admit(self, row):
        identity = row["id"]
        require(not self.store.db.in_transaction, "epoch", "Admission requires its own commits.", 503)
        epoch, initial = self.store.begin_epoch(identity, preflight=True)
        attempted = False
        worker = None
        path = None
        try:
            path = Path(self.temp.name) / (epoch + ".json")
            private.write_new(path, json.dumps(config(self.settings, initial, lab_ports=self.lab_ports)))
            checked([self.settings.xray_binary, "run", "-test", "-config", str(path)], timeout=1)
            # Check both listener ports before launching, then require our guard
            # to remain alive after stats: never adopt another process's API.
            for port in (self.settings.port_start + row["slot"], self.settings.api_port_start + row["slot"]):
                probe_listener_port(port)
            # Recheck after potentially slow configuration validation. Admission
            # must not begin after a concurrent revoke/disable has committed.
            with self.store.transaction():
                current, now = self.store.get(identity), self.store.now()
                require(self.store.policy(current, now) == "active" and not current["fault"]
                        and current["current_epoch"] == epoch and current["revision"] == initial["revision"],
                        "policy_denied", "Device cannot be admitted.", 409)
            if self.admission_options:
                self.store.expose_epoch(identity, epoch, gated=True)
            else:
                self.store.expose_epoch(identity, epoch)
            # The proof deletion above is already durable. Hold the SQLite
            # writer lock through the final policy check and construction.
            with self.store.transaction():
                now = self.store.now()
                current = self.store.get(identity)
                require(self.store.policy(current, now) == "active" and not current["fault"]
                        and not current["time_fault"] and current["current_epoch"] == epoch
                        and current["revision"] == initial["revision"],
                        "policy_denied", "Device cannot be admitted.", 409)
                attempted = True
                worker = Worker(self.settings.xray_binary, path, lease=self._seconds(current, now))
                expiry = self.store.expiry(current)
                if expiry is not None and abs(self._seconds(current, now) - (expiry - now)) < .001:
                    worker.scheduled_expiry = expiry
                self.workers[identity] = (epoch, worker, path)
            end = time.monotonic() + 2
            while time.monotonic() < end and worker.alive():
                try:
                    with self.store.transaction():
                        sampled = self.store.now()
                    up, down = stats(self.settings.xray_binary, self.settings.api_port_start + row["slot"])
                    self.store.account(identity, epoch, up, down, observed_at=sampled)
                    # Wait once for startup bind failure to reach the guard.
                    time.sleep(.06)
                    require(worker.alive(), "unavailable", "Worker unavailable.", 503)
                    return
                except Error:
                    time.sleep(.05)
            raise unavailable()
        except BaseException:
            self.store.invalidate_untouched(epoch)
            if worker:
                worker.stop()
            self.workers.pop(identity, None)
            self.store.close_epoch(identity, epoch, uncertain=attempted,
                                   reason="runtime_unavailable" if attempted else "preflight_denied")
            if path is not None:
                path.unlink(missing_ok=True)
            raise

    def _stop(self, row, *, uncertain=False, reason=None):
        item = self.workers.pop(row["id"], None)
        if item:
            epoch, worker, path = item
            if uncertain:
                self.store.invalidate_untouched(epoch)
            worker.stop()
            with self.store.transaction():
                current, now = self.store.get(row["id"]), self.store.now()
                policy = self.store.policy(current, now)
                reason = reason or (policy if policy != "active" else "shutdown")
                # Even a successful pre-stop query misses the final data-path
                # tail. Retain the lower bound and expose the uncertainty.
                block = uncertain or (current["validity_seconds"] is not None and current["activated_at"] is None)
                self.store.close_epoch(row["id"], epoch, uncertain=True, reason=reason, block=block,
                                       gated=bool(self.admission_options))
            path.unlink(missing_ok=True)

    def _admission_available(self):
        return self.admission_options is None or (self.admission is not None and self.admission.healthy())

    def tick(self):
        require(self.ready, "unavailable", "Runtime is not started.", 503)
        cycle_start = time.monotonic()
        rows = self.store.runtime_rows()
        with self.store.transaction():
            sampled = self.store.now()
        # Poll existing workers in bounded parallel batches. Renewal happens
        # only after the COMPLETE cycle and committed accounting for all users.
        futures = {row["id"]: self.pool.submit(stats, self.settings.xray_binary, self.settings.api_port_start + row["slot"])
                   for row in rows if row["id"] in self.workers}
        for row in rows:
            identity = row["id"]
            if identity not in self.workers:
                continue
            epoch, worker, _ = self.workers[identity]
            try:
                up, down = futures[identity].result()
                require(worker.alive(), "unavailable", "Worker unavailable.", 503)
                self.store.account(identity, epoch, up, down, observed_at=sampled)
            except Exception:
                self.store.invalidate_untouched(epoch)
                with self.store.transaction():
                    now = self.store.now()
                scheduled = getattr(worker, "expired", lambda _: False)(now)
                self._stop(row, uncertain=not scheduled, reason="expired" if scheduled else "runtime_unavailable")
        # New admission is intentionally one per tick: startup cannot consume
        # 20 sequential timeout budgets while starving existing users' leases.
        admitted = False
        for row in sorted(self.store.runtime_rows(), key=lambda r: (r["slot"] - self.next_slot) % MAX_DEVICES):
            now = self.store.clock()
            if row["fault"]:
                self._stop(row, uncertain=True, reason="runtime_unavailable")
            elif self.store.policy(row, now) != "active":
                self._stop(row)
            elif (row["id"] not in self.workers and not admitted and not self.stop_event.is_set()
                  and time.monotonic() - cycle_start < 1
                  and time.monotonic() >= self.retry_after.get(row["id"], 0) and self._admission_available()):
                admitted = True
                self.next_slot = (row["slot"] + 1) % MAX_DEVICES
                try:
                    self._admit(row)
                except Exception:
                    # An unavailable worker is never acknowledged or rendered.
                    self.retry_after[row["id"]] = time.monotonic() + 5
                    continue
        for row in self.store.runtime_rows():
            item = self.workers.get(row["id"])
            if item is None:
                continue
            _, worker, _ = item
            try:
                # Refuse stale cycle results, including delayed fsync/startup.
                require(time.monotonic() - cycle_start < MAX_LEASE - 1 and worker.alive())
                # Serialize policy check, lease issue and DB acknowledgement
                # against local and separate-process admin mutations.
                with self.store.transaction():
                    current, now = self.store.get(row["id"]), self.store.now()
                    require(self.store.policy(current, now) == "active", "policy_denied", "Current policy does not permit access.", 409)
                    require(not current["fault"])
                    seconds = self._seconds(current, now)
                    worker.renew(seconds)
                    expiry = self.store.expiry(current)
                    worker.scheduled_expiry = expiry if expiry is not None and abs(seconds - (expiry - now)) < .001 else None
                    if self._admission_available():
                        self.store.db.execute("UPDATE devices SET runtime_revision=revision,lease_until=?,runtime_config_hash=? WHERE id=?",
                                              (now + seconds, self.settings.fingerprint(), row["id"]))
                    else:
                        # Keep accounting and policy-bounded guards for established streams.
                        # Withdraw the acknowledgement used by the gate and profile renderer.
                        self.store.db.execute("UPDATE devices SET runtime_revision=NULL,lease_until=NULL,runtime_config_hash=NULL WHERE id=?",
                                              (row["id"],))
            except Error as exc:
                uncertain = exc.code != "policy_denied"
                self._stop(row, uncertain=uncertain, reason="runtime_unavailable" if uncertain else None)
            except Exception:
                self._stop(row, uncertain=True, reason="runtime_unavailable")

    def run(self):
        try:
            self.start()
            while not self.stop_event.is_set():
                start = time.monotonic()
                self.tick()
                self.stop_event.wait(max(0, POLL_INTERVAL - (time.monotonic() - start)))
        finally:
            self.close()

    def close(self):
        self.ready = False
        self.stop_event.set()
        if self.admission:
            self.admission.close()
            self.admission = None
        for row in self.store.runtime_rows():
            if row["id"] in self.workers:
                epoch, worker, _ = self.workers[row["id"]]
                uncertain = not worker.alive()
                try:
                    with self.store.transaction():
                        sampled = self.store.now()
                    up, down = stats(self.settings.xray_binary, self.settings.api_port_start + row["slot"])
                    self.store.account(row["id"], epoch, up, down, observed_at=sampled)
                except Exception:
                    self.store.invalidate_untouched(epoch)
                    with self.store.transaction():
                        now = self.store.now()
                    scheduled = getattr(worker, "expired", lambda _: False)(now)
                    uncertain = not scheduled
                else:
                    scheduled = False
                reason = "expired" if scheduled else "runtime_unavailable" if uncertain else None
                self._stop(row, uncertain=uncertain, reason=reason)
        if self.pool:
            self.pool.shutdown(wait=True, cancel_futures=True)
            self.pool = None
        if self.temp:
            self.temp.cleanup()
            self.temp = None
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None
