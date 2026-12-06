#!/usr/bin/env python3
"""Read-only health probes; the only writes are bounded local monitor state."""

import argparse
import datetime as dt
import fcntl
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import selectors
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time


TIMEOUT = 4
MAX_CAPTURE = 16384
MAX_JSON = 4096
RESOLVERS = ("1.1.1.1", "8.8.8.8")
SERVICES = (
    "bynet-api.service", "bynet-runtime.service", "bynet-ingress.service",
    "bynet-public-gateway.service", "bynet-firewall.service",
)
RENEW_TIMER = "bynet-acme-renew.timer"
RENEW_SERVICE = "bynet-acme-renew.service"
BACKUP_TIMER = "bynet-backup.timer"
BACKUP_SERVICE = "bynet-backup.service"
BACKUP_MAX_AGE_US = 36 * 3600 * 1_000_000
EXPIRY_CODES = ("unknown", "over_30_days", "within_30_days", "within_14_days",
                "within_7_days", "within_1_day", "expired")
SEVERITIES = {"ok": 0, "warning": 1, "critical": 2}


class ProbeError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error includes operator-supplied values.
        raise ProbeError()


def validate_host(host):
    if not isinstance(host, str) or not 1 <= len(host) <= 253 or not host.isascii():
        raise ProbeError()
    host = host.lower()
    labels = host.split(".")
    if len(labels) < 2 or not re.fullmatch(r"[a-z][a-z0-9-]*", labels[-1]):
        raise ProbeError()
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
           for x in labels):
        raise ProbeError()
    return host


def validate_local_gateway(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9.]{7,15}:[0-9]{4,5}", value):
        raise ProbeError()
    address, port = value.split(":")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ProbeError() from None
    if (not any(ip in ipaddress.IPv4Network(network) for network in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
            or not 1024 <= int(port) <= 65535):
        raise ProbeError()
    return str(ip), int(port)


def bounded_command(argv):
    """No shell; discard stderr, cap stdout, kill and reap on timeout/overflow."""
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL, env={"LC_ALL": "C", "PATH": "/usr/bin"}) as proc:
        try:
            data = bytearray()
            deadline = time.monotonic() + TIMEOUT
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise ProbeError()
                    chunk = os.read(proc.stdout.fileno(), min(4096, MAX_CAPTURE + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > MAX_CAPTURE:
                        raise ProbeError()
            if proc.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
                raise ProbeError()
            return data.decode("ascii", errors="strict")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def dns_answers(host, resolver):
    answer = bounded_command([
        "/usr/bin/dig", "-r", "@" + resolver, host + ".", "A", "+dnssec", "+adflag",
        "+nocdflag", "+time=2", "+tries=1", "+noall", "+comments", "+answer",
    ])
    if len(answer) > MAX_CAPTURE:
        raise ProbeError()
    headers = re.findall(r"^;; ->>HEADER<<- .*status: ([A-Z]+),", answer, re.M)
    flags = re.findall(r"^;; flags: ([^;]*);", answer, re.M)
    if headers != ["NOERROR"] or len(flags) != 1:
        raise ProbeError()
    flag_set = set(flags[0].split())
    if not {"qr", "ad"} <= flag_set or {"cd", "tc"} & flag_set:
        raise ProbeError()
    addresses = set()
    for line in answer.splitlines():
        if not line.strip() or line.startswith(";"):
            continue
        fields = line.split()
        # Deliberately require direct A records; aliases are not this monitor's contract.
        if len(fields) >= 4 and fields[3] == "RRSIG":
            continue
        if (len(fields) != 5 or fields[0].lower() != host + "."
                or not fields[1].isdigit() or fields[2:4] != ["IN", "A"]):
            raise ProbeError()
        addresses.add(str(ipaddress.IPv4Address(fields[4])))
    if not addresses:
        raise ProbeError()
    return addresses


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Use a checked numeric endpoint, retaining hostname verification and SNI."""
    def __init__(self, host, address, port=443):
        super().__init__(host, port=port, timeout=TIMEOUT, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        # No unbounded getaddrinfo call or proxy configuration.
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(TIMEOUT)
        self.sock.connect((self.address, self.port))
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


def https_probe(host, address, port=443):
    conn = PinnedHTTPSConnection(host, address, port)
    watchdog = None
    try:
        conn.connect()  # TCP and TLS handshake each have a bounded socket timeout.
        expiry = ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"])

        def interrupt():
            try:
                conn.sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

        # A wall-clock deadline also bounds peers that slowly drip HTTP headers.
        watchdog = threading.Timer(TIMEOUT, interrupt)
        watchdog.daemon = True
        watchdog.start()
        conn.request("GET", "/app/", headers={"Host": host, "Connection": "close", "Accept": "text/html"})
        response = conn.getresponse()
        try:
            status = response.status
            # Never read the response body and never follow redirects.
        finally:
            response.close()
        return status, expiry
    finally:
        if watchdog is not None:
            watchdog.cancel()
            watchdog.join()
        conn.close()


def check(code, severity="ok"):
    return {"code": code, "severity": severity}


def system_properties(unit, properties):
    raw = bounded_command(["/usr/bin/systemctl", "--system", "--no-pager", "show", unit,
                           "--property=" + ",".join(properties)])
    values = {}
    for line in raw.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in properties or key in values:
            raise ProbeError()
        values[key] = value
    if set(values) != set(properties):
        raise ProbeError()
    return values


def backup_status():
    values = system_properties(BACKUP_SERVICE, (
        "LoadState", "ActiveState", "Result", "ExecMainStatus", "ExecMainExitTimestampMonotonic"))
    if values["LoadState"] != "loaded":
        return check("backup_missing", "critical")
    if values["ActiveState"] in ("activating", "deactivating"):
        return check("backup_running", "warning")
    if values["Result"] != "success" or values["ExecMainStatus"] != "0":
        return check("backup_command_failed", "critical")
    if values["ActiveState"] != "inactive":
        return check("backup_state_unexpected", "critical")
    timestamp = values["ExecMainExitTimestampMonotonic"]
    if not re.fullmatch(r"[0-9]{1,20}", timestamp):
        raise ProbeError()
    completed_us = int(timestamp)
    # systemd's monotonic timestamps are microseconds in this boot's clock domain.
    now_us = time.monotonic_ns() // 1000
    if completed_us > now_us:
        raise ProbeError()
    if completed_us == 0:
        severity = "critical" if now_us > BACKUP_MAX_AGE_US else "warning"
        return check("backup_no_recorded_completion", severity)
    if now_us - completed_us > BACKUP_MAX_AGE_US:
        return check("backup_completion_stale", "critical")
    return check("backup_command_succeeded_recently")


def expiry_status(expiry, now):
    days = (expiry - now) / 86400
    if not math.isfinite(days):
        raise ProbeError()
    if days <= 0:
        code = "expired"
    else:
        code = next((f"within_{n}_day" + ("s" if n != 1 else "")
                     for n in (1, 7, 14, 30) if days <= n), "over_30_days")
    return {"code": code, "severity": "ok" if code == "over_30_days" else "warning",
            "days_remaining": max(-99999, min(99999, math.floor(days)))}


def run_checks(host, now, local_gateway=None):
    checks = {}
    expiry = {"code": "unknown", "severity": "unknown", "days_remaining": None}
    addresses = None
    try:
        first, second = (dns_answers(host, resolver) for resolver in RESOLVERS)
        if first != second:
            checks["dns"] = check("dns_mismatch", "critical")
        else:
            checks["dns"] = check("dns_validated")
            addresses = first
    except Exception:
        checks["dns"] = check("dns_validation_failed", "critical")
    prefix = "local_" if local_gateway is not None else ""
    if local_gateway is not None:
        checks["wan_https"] = check("not_tested", "warning")
    if local_gateway is not None or addresses:
        try:
            if local_gateway is not None:
                status, end = https_probe(host, *local_gateway)
            else:
                status, end = https_probe(host, sorted(addresses)[0])
            expiry = expiry_status(end, now)
            checks["https"] = (check(prefix + "https_ok") if status == 200
                               else check(prefix + "https_status_failed", "critical"))
            if expiry["code"] == "expired":
                checks["https"] = check(prefix + "tls_expired", "critical")
        except ssl.SSLCertVerificationError:
            checks["https"] = check(prefix + "tls_untrusted", "critical")
        except Exception:
            checks["https"] = check(prefix + "https_failed", "critical")
    else:
        checks["https"] = check("https_skipped_dns", "critical")
    for unit in (*SERVICES, RENEW_TIMER, BACKUP_TIMER):
        try:
            values = system_properties(unit, ("LoadState", "ActiveState"))
            active = values == {"LoadState": "loaded", "ActiveState": "active"}
            checks[unit] = check("active") if active else check("inactive", "critical")
        except Exception:
            checks[unit] = check("service_check_failed", "critical")
    try:
        values = system_properties(RENEW_SERVICE, (
            "LoadState", "ActiveState", "Result", "ExecMainStatus", "ExecMainStartTimestampMonotonic"))
        if values["LoadState"] != "loaded":
            checks["renewal"] = check("renewal_missing", "critical")
        elif not values["ExecMainStartTimestampMonotonic"].isdigit():
            raise ProbeError()
        elif values["Result"] != "success" or values["ExecMainStatus"] != "0":
            checks["renewal"] = check("renewal_command_failed", "critical")
        elif values["ActiveState"] in ("activating", "active", "deactivating"):
            checks["renewal"] = check("renewal_running", "warning")
        elif values["ActiveState"] != "inactive":
            checks["renewal"] = check("renewal_state_failed", "critical")
        elif int(values["ExecMainStartTimestampMonotonic"]) == 0:
            checks["renewal"] = check("renewal_never_run", "warning")
        else:
            checks["renewal"] = check("renewal_command_succeeded")
    except Exception:
        checks["renewal"] = check("renewal_check_failed", "critical")
    try:
        checks["backup"] = backup_status()
    except Exception:
        checks["backup"] = check("backup_check_unavailable", "critical")
    return checks, expiry


def report(checks, expiry, now, previous=None):
    health = "critical" if any(c["severity"] == "critical" for c in checks.values()) else "ok"
    severity = max([c["severity"] for c in checks.values()] +
                   ["warning" if expiry["severity"] == "warning" else "ok"], key=SEVERITIES.get)
    old_health = previous["health"] if previous else None
    transition = ("initial" if previous is None else "unchanged" if old_health == health
                  else "failure" if health == "critical" else "recovery")
    return {"version": 1, "timestamp": dt.datetime.fromtimestamp(now, dt.timezone.utc).isoformat(),
            "health": health, "severity": severity, "severity_code": SEVERITIES[severity],
            "checks": checks, "expiry": expiry,
            "transition": {"health": transition,
                           "previous_severity": previous["severity"] if previous else None,
                           "expiry_changed": previous["expiry"] != expiry["code"] if previous else None}}


def read_state(directory):
    try:
        fd = os.open("status.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ProbeError()
        data = stream.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise ProbeError()
    value = json.loads(data)
    if (set(value) != {"health", "severity", "expiry"} or value["health"] not in ("ok", "critical")
            or value["severity"] not in SEVERITIES or value["expiry"] not in EXPIRY_CODES):
        raise ProbeError()
    return value


def write_state(directory, result):
    value = {"health": result["health"], "severity": result["severity"], "expiry": result["expiry"]["code"]}
    temporary = ".status-" + os.urandom(8).hex() + ".tmp"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            json.dump(value, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, "status.json", src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def monitor(host, state_dir, now, local_gateway=None):
    # The operator/systemd must create this private directory; never create parent paths.
    directory = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ProbeError()
        # Lock the directory itself; no lock-file or stale-file races.
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = None
        state_bad = False
        try:
            previous = read_state(directory)
        except Exception:
            state_bad = True
        checks, expiry = run_checks(host, now, local_gateway)
        checks["state"] = check("state_read_failed", "critical") if state_bad else check("state_ok")
        result = report(checks, expiry, now, previous)
        try:
            write_state(directory, result)
        except Exception:
            checks["state"] = check("state_write_failed", "critical")
            result = report(checks, expiry, now, previous)
        return result
    finally:
        os.close(directory)


def main(argv=None):
    now = time.time()
    unknown = {"code": "unknown", "severity": "unknown", "days_remaining": None}
    try:
        parser = Parser(description=__doc__)
        parser.add_argument("--host", required=True)
        parser.add_argument("--state-dir", required=True)
        parser.add_argument("--local-gateway", help="RFC1918 IPv4:port (1024-65535); local HTTPS only")
        parser.add_argument("--dry-run", action="store_true", help="validate arguments only; no probes or writes")
        args = parser.parse_args(argv)
        host = validate_host(args.host)
        local_gateway = validate_local_gateway(args.local_gateway) if args.local_gateway is not None else None
        if not Path(args.state_dir).is_absolute():
            raise ProbeError()
    except Exception:
        result = report({"monitor": check("invalid_configuration", "critical")}, unknown, now)
    else:
        if args.dry_run:
            result = report({"monitor": check("dry_run_no_checks", "warning")}, unknown, now)
            result["health"] = "unknown"
        else:
            try:
                result = monitor(host, args.state_dir, now, local_gateway)
            except Exception:
                result = report({"monitor": check("monitor_state_unavailable", "critical")}, unknown, now)
    output = json.dumps(result, separators=(",", ":"), ensure_ascii=True)
    if len(output) > MAX_JSON:
        result = report({"monitor": check("output_limit", "critical")}, unknown, now)
        output = json.dumps(result, separators=(",", ":"))
    print(output)
    return result["severity_code"]


if __name__ == "__main__":
    sys.exit(main())
