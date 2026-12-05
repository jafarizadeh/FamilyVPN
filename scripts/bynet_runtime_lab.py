#!/usr/bin/env python3
"""Disposable, entirely local Xray/TLS two-device enforcement lab.

Uses a caller-supplied binary; never downloads anything or opens external URLs.
All identities, keys, certificates, echo targets and state are temporary. A tiny
VLESS test client holds TCP and UDP streams open; it is not a mobile VPN client.
The lab's precise echo-port exception is not accepted by runtime settings/CLI.
"""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.bynet import private
from backend.bynet.cli import Parser
from backend.bynet.errors import Error, require
from backend.bynet.profile import Settings
from backend.bynet.runtime import Controller, checked
from backend.bynet.state import Store


class TCPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        try:
            while value := self.request.recv(65536):
                self.request.sendall(value)
        except OSError:
            pass


class UDPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def available_block():
    # Hold all 40 temporary port reservations simultaneously; no operational
    # service is stopped if a collision occurs between reservation and startup.
    for _ in range(100):
        held = []
        try:
            first = socket.socket()
            first.bind(("127.0.0.1", 0))
            base = first.getsockname()[1]
            held.append(first)
            if base > 65496:
                continue
            for port in range(base + 1, base + 40):
                sock = socket.socket()
                held.append(sock)
                sock.bind(("127.0.0.1", port))
            return base, base + 20
        except OSError:
            continue
        finally:
            for sock in held:
                sock.close()
    raise Error("unavailable", "No isolated loopback port block is available.", 503)


def certificates(root):
    key, cert = root / "lab.key", root / "lab.pem"
    checked(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=synthetic.invalid", "-addext", "subjectAltName=DNS:synthetic.invalid",
             "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", str(key), "-out", str(cert)], timeout=15)
    key.chmod(0o600)
    cert.chmod(0o600)
    return key, cert


class Stream:
    """Minimal VLESS/TLS test traffic using only synthetic lab identities."""
    def __init__(self, port, identifier, ca, destination, *, udp=False):
        context = ssl.create_default_context(cafile=str(ca))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        raw = socket.create_connection(("127.0.0.1", port), timeout=1)
        try:
            self.sock = context.wrap_socket(raw, server_hostname="synthetic.invalid")
        except BaseException:
            raw.close()
            raise
        self.sock.settimeout(1)
        self.udp, self.first = udp, True
        header = b"\x00" + uuid.UUID(identifier).bytes + b"\x00" + bytes([2 if udp else 1])
        header += struct.pack("!H", destination) + b"\x01" + socket.inet_aton("127.0.0.1")
        self.sock.sendall(header)

    def read(self, length):
        result = b""
        while len(result) < length:
            part = self.sock.recv(length - len(result))
            if not part:
                raise OSError("Synthetic stream closed")
            result += part
        return result

    def ping(self, value=b"synthetic-payload"):
        self.sock.sendall((struct.pack("!H", len(value)) if self.udp else b"") + value)
        if self.first:
            prefix = self.read(2)
            require(prefix[0] == 0, "lab_failed", "Invalid synthetic VLESS response.", 503)
            self.read(prefix[1])
            self.first = False
        size = struct.unpack("!H", self.read(2))[0] if self.udp else len(value)
        require(size == len(value) and self.read(size) == value, "lab_failed", "Synthetic echo mismatch.", 503)

    def close(self):
        self.sock.close()


def denied(operation):
    # A reset TLS connection can leave error state on its calling thread.
    # Model independent clients: each failing probe gets a fresh thread, while
    # the original survivor sockets stay on their original caller throughout.
    with ThreadPoolExecutor(max_workers=1) as peer:
        result = peer.submit(operation)
        try:
            result.result()
        except OSError:
            return
    raise Error("lab_failed", "An access-denial probe unexpectedly succeeded.", 503)


def run(binary, version):
    with tempfile.TemporaryDirectory(prefix="bynet-xray-lab-") as temporary:
        root = Path(temporary)
        key, ca = certificates(root)
        store = Store.initialize(root / "state")
        controller = None
        with contextlib.ExitStack() as cleanup:
            cleanup.callback(store.close)
            tcp = EchoServer(("127.0.0.1", 0), TCPEcho)
            udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), UDPEcho)
            udp.daemon_threads = True
            for server in (tcp, udp):
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
                thread.start()
                cleanup.callback(server.server_close)
                cleanup.callback(server.shutdown)
            ports = (tcp.server_address[1], udp.server_address[1])
            ingress, api = available_block()
            settings = Settings("192.0.2.1", "synthetic.invalid", private.read(ca), ingress, api,
                                str(Path(binary).absolute()), version, str(ca), str(key))
            controller = Controller(store, settings, lab_ports=ports)
            cleanup.callback(controller.close)
            controller.start()
            request = {"owner_label": "Synthetic household", "label": "Synthetic phone",
                       "platform": "android", "core_version": "1.12.0", "quota_bytes": None,
                       "validity_seconds": 60, "expires_at": None}
            identities = [store.create(request)[0]["id"] for _ in range(2)]
            controller.tick()
            controller.tick()
            rows = [store.get(identity) for identity in identities]
            require(all(store.status(identity)["enforcement"] == "available" for identity in identities), "lab_failed", "Xray admission unavailable.", 503)
            require(all(store.status(identity)["activated_at"] is None for identity in identities), "lab_failed", "Idle workers activated duration.", 503)
            streams = []
            for row in rows:
                pair = []
                for port, datagram in zip(ports, (False, True)):
                    stream = Stream(ingress + row["slot"], row["transport_id"], ca, port, udp=datagram)
                    cleanup.callback(stream.close)
                    stream.ping()
                    pair.append(stream)
                streams.append(pair)
            controller.tick()
            require(all(store.status(identity)["used_bytes"] > 0 and store.status(identity)["activated_at"] is not None for identity in identities),
                    "lab_failed", "Authenticated counters were not observed.", 503)
            print("authenticated_TLS_TCP_UDP_and_first_use_counters: PASS", flush=True)
            b_process = controller.workers[identities[1]][1].process
            store.mutate(identities[0], "revoke", {})
            controller.tick()
            for stream in streams[0]:
                denied(stream.ping)
            for port, datagram in zip(ports, (False, True)):
                def cached(port=port, datagram=datagram):
                    with contextlib.closing(Stream(ingress + rows[0]["slot"], rows[0]["transport_id"], ca, port, udp=datagram)) as stream:
                        stream.ping()
                denied(cached)
            for stream in streams[1]:
                stream.ping(b"surviving-original-udp" if stream.udp else b"surviving-original-tcp")
            require(controller.workers[identities[1]][1].process is b_process and b_process.poll() is None,
                    "lab_failed", "The unaffected worker was restarted.", 503)
            print("revoked_A_TCP_UDP_closed_cached_A_denied_B_original_streams_preserved: PASS", flush=True)
            # Management API and unlisted loopback ports must be inaccessible
            # even though this disposable lab allows its two echo targets.
            for forbidden in (api + rows[1]["slot"], ingress + rows[1]["slot"]):
                def forbidden_probe():
                    with contextlib.closing(Stream(ingress + rows[1]["slot"], rows[1]["transport_id"], ca, forbidden)) as stream:
                        stream.ping()
                denied(forbidden_probe)
            print("VPN_to_management_and_unlisted_loopback_denied: PASS", flush=True)
            controller.tick()
            before = store.status(identities[1])
            for stream in streams[1]:
                stream.close()
            controller.close()
            # Restart retains the measured totals and the first-use deadline.
            controller = Controller(store, settings, lab_ports=ports)
            cleanup.callback(controller.close)
            controller.start()
            controller.tick()
            after = store.status(identities[1])
            require(after["used_bytes"] >= before["used_bytes"] and after["activated_at"] == before["activated_at"]
                    and after["expires_at"] == before["expires_at"], "lab_failed", "Restart changed accounting or first-use policy.", 503)
            # Exhaustion closes an already established stream without relying
            # on reauthentication; quota includes upload and download.
            row = store.get(identities[1])
            with contextlib.closing(Stream(ingress + row["slot"], row["transport_id"], ca, ports[0])) as stream:
                stream.ping(b"post-restart-echo")
                print("clean_controller_restart_preserves_usage_and_first_use_deadline: PASS", flush=True)
                stream.ping(b"synthetic-quota" * 100)
                store.mutate(row["id"], "renew", {"quota_bytes": 1})
                controller.tick()
                denied(stream.ping)
                require(store.status(row["id"])["status"] == "exhausted", "lab_failed", "Quota did not exhaust.", 503)
            print("quota_exhaustion_closes_existing_stream: PASS", flush=True)
            # Renewing duration remains relative to the original activation.
            store.mutate(row["id"], "renew", {"quota_bytes": None, "validity_seconds": 1})
            time.sleep(1.05)
            controller.tick()
            require(store.status(row["id"])["status"] == "expired" and row["id"] not in controller.workers,
                    "lab_failed", "Original first-use deadline was reset.", 503)
            print("non_resetting_first_use_expiry: PASS", flush=True)
    print("BYNET_XRAY_LAB: PASS (local synthetic TLS/VLESS only; no phone/WAN/20-device claim)", flush=True)


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("--xray", help="Explicit trusted local Xray binary; defaults to PATH lookup.")
    parser.add_argument("--version", help="Exact expected Xray version; required for execution.")
    parser.add_argument("--dry-run", action="store_true", help="Describe the lab without files, sockets or processes.")
    args = parser.parse_args(argv)
    if args.dry_run:
        print('{"dry_run":true,"external_network":false,"live_infrastructure":false,"synthetic_devices":2}')
        return 0
    binary = args.xray or shutil.which("xray")
    if not binary or not args.version:
        print("BYNET_XRAY_LAB: UNAVAILABLE (supply a trusted Xray binary and exact version; no engine test ran)")
        return 2
    try:
        run(binary, args.version)
        return 0
    except PermissionError:
        print("BYNET_XRAY_LAB: UNAVAILABLE (environment forbids a required local operation)")
    except Exception:
        print("BYNET_XRAY_LAB: FAIL (synthetic transport or enforcement test failed; sensitive details suppressed)")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
