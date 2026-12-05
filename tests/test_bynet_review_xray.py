"""Opt-in real-worker checks. BYNET_TEST_XRAY must name a local Xray executable.

All listeners and echo traffic use loopback. The only TLS material is generated
in a fresh owner-only temporary directory and removed at the end of the run.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import http.client
import json
import os
from pathlib import Path
import random
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from backend.bynet import private
from backend.bynet.errors import Error
from backend.bynet.http import Server
from backend.bynet.profile import Settings
from backend.bynet.runtime import Controller
from backend.bynet.state import Store, stamp

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
from certificate_rotation_lab import HOST, ca, client_config, leaf
from xray_loopback_lab import wait_ready

LOOPBACK = "127.0.0.1"
XRAY = os.environ.get("BYNET_TEST_XRAY")


class TCPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(1024):
                self.request.sendall(data)
        except OSError:
            pass


class UDPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def running_server(stack, server):
    stack.enter_context(server)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
    thread.start()
    stack.callback(thread.join, 2)
    stack.callback(server.shutdown)
    return server.server_address[1]


def block_of_ports(width=2):
    # Probe both protocols while selecting a block. Runtime checks ownership
    # again when starting a worker. No persistent mapping or firewall rule.
    for _ in range(100):
        base = random.randrange(20000, 54000)
        with ExitStack() as ports:
            try:
                for offset in range(width):
                    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                        sock = ports.enter_context(socket.socket(type=kind))
                        sock.bind((LOOPBACK, base + offset))
                return base
            except OSError:
                continue
    raise RuntimeError("Local test port block unavailable")


@unittest.skipUnless(XRAY and sys.platform.startswith("linux"), "set BYNET_TEST_XRAY to run Linux loopback Xray integration")
class RealWorkerReview(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        trust = ca(self.root, "fixture-ca")
        key, cert = leaf(self.root, "fixture-leaf", trust)
        for file in (*trust, key, cert):
            file.chmod(0o600)
        self.trust = trust[1]
        self.binary = str(Path(XRAY).resolve(strict=True))
        version = subprocess.run([self.binary, "version"], capture_output=True, check=True, timeout=5).stdout.decode().split()[1]
        base = block_of_ports(20)
        api = block_of_ports(20)
        while abs(api - base) < 20:
            api = block_of_ports(20)
        self.settings = Settings("192.0.2.1", HOST, self.trust.read_text(), base, api, self.binary, version, str(cert), str(key))
        self.store = Store.initialize(self.root / "state")
        self.stack.callback(self.store.close)

    def enroll(self, label, **policy):
        device, _ = self.store.create({"owner_label": "fixture", "label": label, "platform": "android", "core_version": "1.12.0", **policy})
        return self.store.get(device["id"])

    def start_controller(self, echo_ports=()):
        control = Controller(self.store, self.settings, lab_ports=echo_ports)
        control.start()
        self.stack.callback(control.close)
        return control

    def start_client(self, row, tcp_echo, udp_echo):
        port = block_of_ports()
        conf = client_config(port, self.settings.port_start + row["slot"], row["transport_id"], self.trust)
        conf["inbounds"] = [{"listen": LOOPBACK, "port": port + index, "protocol": "dokodemo-door",
                             "settings": {"address": LOOPBACK, "port": dest, "network": protocol}}
                            for index, (protocol, dest) in enumerate((("tcp", tcp_echo), ("udp", udp_echo)))]
        path = self.root / ("client-" + str(row["slot"]) + ".json")
        private.write_new(path, json.dumps(conf))
        process = subprocess.Popen([self.binary, "run", "-config", str(path)], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            if process.poll() is None:
                process.kill()
            process.wait(timeout=3)
        self.stack.callback(stop)
        wait_ready(process, port)
        tcp = self.stack.enter_context(socket.create_connection((LOOPBACK, port), timeout=1.5))
        udp = self.stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.settimeout(1.5)
        udp.connect((LOOPBACK, port + 1))
        return tcp, udp, port

    def echo(self, sock, payload):
        sock.sendall(payload)
        if sock.type == socket.SOCK_DGRAM:
            self.assertEqual(sock.recv(len(payload) + 1), payload)
            return
        received = bytearray()
        while len(received) < len(payload):
            chunk = sock.recv(len(payload) - len(received))
            self.assertTrue(chunk, "TCP stream ended before echo")
            received.extend(chunk)
        self.assertEqual(received, payload)

    def denied(self, sock, payload):
        try:
            sock.sendall(payload)
            self.assertFalse(sock.recv(100), "Unexpected echo after policy cutoff")
        except (ConnectionError, TimeoutError):
            pass

    def test_existing_tcp_udp_streams_and_controller_stall(self):
        tcp_echo = running_server(self.stack, socketserver.ThreadingTCPServer((LOOPBACK, 0), TCPEcho))
        udp_echo = running_server(self.stack, socketserver.UDPServer((LOOPBACK, 0), UDPEcho))
        a, b = self.enroll("A"), self.enroll("B")
        control = self.start_controller((tcp_echo, udp_echo))
        control.tick()
        control.tick()
        for row in (a, b):
            self.assertEqual(self.store.status(row["id"])["enforcement"], "available")
            self.assertIsNone(self.store.status(row["id"])["activated_at"])
        (atcp, audp, aport), (btcp, budp, _) = [self.start_client(row, tcp_echo, udp_echo) for row in (a, b)]
        for name, sock in (("A TCP", atcp), ("A UDP", audp), ("B TCP", btcp), ("B UDP", budp)):
            try:
                self.echo(sock, b"before")
            except OSError as exc:
                self.fail(f"{name} initial loopback echo failed ({type(exc).__name__})")
        control.tick()
        for row in (a, b):
            status = self.store.status(row["id"])
            self.assertGreaterEqual(status["used_bytes"], len(b"before") * 4)
            self.assertIsNotNone(status["activated_at"])
        self.store.mutate(a["id"], "revoke", {})
        control.tick()
        self.denied(atcp, b"revoked-tcp")
        self.denied(audp, b"revoked-udp")
        with socket.create_connection((LOOPBACK, aport), timeout=.75) as fresh:
            self.denied(fresh, b"cached-profile")
        self.echo(btcp, b"surviving-tcp")
        self.echo(budp, b"surviving-udp")
        # No controller ticks or EOF. The independent guard must stop forwarding
        # on the very same socket after its most recently acknowledged lease.
        _, worker, _ = control.workers[b["id"]]
        remaining = max(0, worker.deadline - time.monotonic())
        self.assertLessEqual(remaining, 8)
        time.sleep(remaining + .75)
        self.denied(btcp, b"stalled-controller")
        self.denied(budp, b"stalled-udp")

    def expire_metered_device(self, quota=None):
        tcp_echo = running_server(self.stack, socketserver.ThreadingTCPServer((LOOPBACK, 0), TCPEcho))
        udp_echo = running_server(self.stack, socketserver.UDPServer((LOOPBACK, 0), UDPEcho))
        row = self.enroll("renewal", quota_bytes=quota)
        control = self.start_controller((tcp_echo, udp_echo))
        control.tick()
        tcp, _, _ = self.start_client(row, tcp_echo, udp_echo)
        self.echo(tcp, b"meter-before-expiry")
        self.store.mutate(row["id"], "renew", {"expires_at": stamp(time.time() + 1.5)})
        control.tick()
        self.assertGreater(self.store.status(row["id"])["used_bytes"], 0)
        usage = self.store.status(row["id"])["used_bytes"]
        # The independent guard cuts traffic on schedule between controller
        # polls. This is a normal expiry with the controller still alive.
        time.sleep(2)
        self.denied(tcp, b"after-expiry")
        control.tick()
        expired = self.store.status(row["id"])
        self.assertEqual(expired["status"], "expired")
        self.assertEqual(expired["last_stop_reason"], "expired")
        self.assertTrue(expired["accounting_uncertain"], "The final interval has no verified byte sample")
        return row["id"], usage, control

    def test_normal_time_expiry_can_be_renewed_with_usage_intact(self):
        identity, usage, control = self.expire_metered_device()
        self.store.mutate(identity, "renew", {"expires_at": stamp(time.time() + 60)})
        control.tick()
        renewed = self.store.status(identity)
        self.assertTrue(renewed["accounting_uncertain"])
        self.assertGreaterEqual(renewed["used_bytes"], usage)
        self.assertEqual(renewed["enforcement"], "available")

    def test_finite_renewal_never_reuses_indeterminate_old_credit(self):
        old_cap = 10000
        identity, usage, control = self.expire_metered_device(old_cap)
        self.store.mutate(identity, "renew", {"expires_at": stamp(time.time() + 60)})
        control.tick()
        held = self.store.status(identity)
        self.assertNotEqual(held["enforcement"], "available")
        self.assertGreaterEqual(held["used_bytes"], usage)
        self.assertTrue(held["accounting_uncertain"])
        # Grant an explicit increment. The previous unsampled headroom could
        # already have been delivered; only the new credit is safe to spend.
        new_credit = 256
        try:
            self.store.mutate(identity, "renew", {"quota_bytes": old_cap + new_credit})
        except Error:
            control.tick()
            self.assertNotEqual(self.store.status(identity)["enforcement"], "available")
            self.assertEqual(self.store.status(identity)["used_bytes"], held["used_bytes"])
            return
        control.tick()
        renewed = self.store.status(identity)
        self.assertEqual(renewed["enforcement"], "available")
        self.assertEqual(renewed["used_bytes"], held["used_bytes"])
        self.assertTrue(renewed["accounting_uncertain"])
        self.assertLessEqual(renewed["remaining_bytes"], new_credit)
        self.assertGreater(renewed["remaining_bytes"], 0)

    def test_guard_death_before_deadline_is_not_a_scheduled_expiry(self):
        row = self.enroll("unexpected exit", expires_at=stamp(time.time() + 2.5))
        identity = row["id"]
        control = self.start_controller()
        control.tick()
        self.assertEqual(self.store.status(identity)["enforcement"], "available")
        _, worker, _ = control.workers[identity]
        self.assertGreater(worker.deadline - time.monotonic(), .5)
        # Signal only the guard handle created by this disposable controller.
        # The controller next polls AFTER the original wall deadline.
        worker.process.kill()
        worker.process.wait(timeout=2)
        time.sleep(max(0, worker.deadline - time.monotonic()) + .2)
        control.tick()
        result = self.store.status(identity)
        self.assertEqual(result["status"], "expired")
        self.assertTrue(result["accounting_uncertain"])
        self.assertNotEqual(result["last_stop_reason"], "expired")
        self.assertNotEqual(result["last_stop_reason"], "clean")
        self.assertTrue(result["last_stop_reason"])

    def test_private_control_api_receives_no_connection_from_vpn(self):
        class CountedAPI(Server):
            accepted = 0

            def get_request(self):
                connection = super().get_request()
                self.accepted += 1
                return connection

        api = CountedAPI((LOOPBACK, 0), self.store)
        api_port = running_server(self.stack, api)
        direct = http.client.HTTPConnection(LOOPBACK, api_port, timeout=2)
        try:
            direct.request("GET", "/health")
            response = direct.getresponse()
            self.assertEqual(response.status, 200)
            response.read()
        finally:
            direct.close()
        accepted = api.accepted
        self.assertGreaterEqual(accepted, 1)
        udp_echo = running_server(self.stack, socketserver.UDPServer((LOOPBACK, 0), UDPEcho))
        row = self.enroll("isolated API")
        # Only the UDP echo fixture is permitted through the transport.
        if udp_echo == api_port:
            udp_echo = running_server(self.stack, socketserver.UDPServer((LOOPBACK, 0), UDPEcho))
        control = self.start_controller((udp_echo,))
        control.tick()
        tcp, udp, _ = self.start_client(row, api_port, udp_echo)
        self.echo(udp, b"authenticated-positive-control")
        health = f"GET /health HTTP/1.0\r\nHost: {LOOPBACK}:{api_port}\r\n\r\n".encode()
        self.denied(tcp, health)
        self.assertEqual(api.accepted, accepted, "VPN reached the private API listener")

    def test_occupied_first_slot_does_not_starve_second(self):
        a, b = self.enroll("A"), self.enroll("B")
        with closing(socket.socket()) as unrelated:
            unrelated.bind((LOOPBACK, self.settings.port_start + a["slot"]))
            unrelated.listen()
            control = self.start_controller()
            for _ in range(4):
                control.tick()
                if self.store.status(b["id"])["enforcement"] == "available":
                    break
            self.assertEqual(self.store.status(b["id"])["enforcement"], "available")
            self.assertNotEqual(self.store.status(a["id"])["enforcement"], "available")
            self.assertEqual(unrelated.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)

    @unittest.skipUnless(os.environ.get("BYNET_TEST_SCALE") == "1", "set BYNET_TEST_SCALE=1 for twenty local Xray clients")
    def test_twenty_active_identities(self):
        tcp_echo = running_server(self.stack, socketserver.ThreadingTCPServer((LOOPBACK, 0), TCPEcho))
        udp_echo = running_server(self.stack, socketserver.UDPServer((LOOPBACK, 0), UDPEcho))
        rows = [self.enroll(f"device-{n}") for n in range(20)]
        control = self.start_controller((tcp_echo, udp_echo))
        stop = threading.Event()
        cycles = []
        failures = []

        def maintain():
            try:
                while not stop.is_set():
                    started = time.monotonic()
                    control.tick()
                    ended = time.monotonic()
                    # Guard object identity is an in-process observation only.
                    guards = frozenset(item[1] for item in control.workers.values())
                    cycles.append((started, ended, guards))
                    stop.wait(max(0, 1 - (ended - started)))
            except BaseException as exc:
                failures.append(type(exc).__name__)

        thread = threading.Thread(target=maintain, daemon=True)
        thread.start()
        def finish():
            stop.set()
            thread.join(12)
        self.stack.callback(finish)
        started = time.monotonic()
        while len([item for item in self.store.listing() if item["enforcement"] == "available"]) < len(rows):
            self.assertFalse(failures, failures)
            self.assertLess(time.monotonic() - started, 60, "Twenty identities did not become available")
            time.sleep(.15)
        admitted = time.monotonic()
        clients = [self.start_client(row, tcp_echo, udp_echo) for row in rows]
        baseline = [self.store.status(row["id"])["used_bytes"] for row in rows]
        rounds = 8
        payload_size = 128

        def exchange(item):
            n, (tcp, udp, _) = item
            data = bytes([n + 1]) * payload_size
            self.echo(tcp, data)
            self.echo(udp, data)

        with ThreadPoolExecutor(max_workers=20) as pool:
            for _ in range(rounds):
                list(pool.map(exchange, enumerate(clients)))
                self.assertEqual(len([s for s in self.store.listing() if s["enforcement"] == "available"]), 20)
                time.sleep(1)
        minimum = rounds * payload_size * 4  # TCP+UDP, upload+download
        deadline = time.monotonic() + 5
        while True:
            status = [self.store.status(row["id"]) for row in rows]
            deltas = [s["used_bytes"] - previous for s, previous in zip(status, baseline)]
            if min(deltas) >= minimum:
                break
            self.assertLess(time.monotonic(), deadline, "Metered bytes did not reach the delivered payload minimum")
            time.sleep(.1)
        self.assertTrue(all(s["activated_at"] and s["online"] for s in status), "Expected all 20 clients to have recent measured traffic")
        finish()
        self.assertFalse(thread.is_alive())
        self.assertFalse(failures, failures)
        full = [sample for sample in cycles if sample[0] >= admitted]
        self.assertGreaterEqual(len(full), rounds)
        original_guards = full[0][2]
        self.assertEqual(len(original_guards), 20)
        self.assertTrue(all(sample[2] == original_guards for sample in full), "Guard unexpectedly changed")
        sampling_gap = max(right[0] - left[0] for left, right in zip(full, full[1:]))
        print(f"\nXray loopback: 20 worker/client pairs; {rounds} rounds; "
              f"admission={admitted-started:.3f}s; maximum full cycle={max(end-start for start,end,_ in full):.3f}s; "
              f"maximum cycle start interval={sampling_gap:.3f}s; "
              f"minimum per-device counter delta={min(deltas)} bytes; guard replacements=0", flush=True)
