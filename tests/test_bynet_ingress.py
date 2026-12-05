"""Disposable loopback tests for the separate ByNet data ingress."""
import asyncio
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from backend.bynet.errors import Error
from backend.bynet.ingress import CHUNK, SOCKET_TABLE_LIMIT, Relay, Settings, UpstreamOwners, _accepted_socket_uid, _proc_endpoint, transfer
from scripts import bynet_ingress


# Production rejects both test addresses. Substitute only the listening
# address in asyncio's bind call; forward to the real, fixed loopback port.
TEST_LISTEN = "127.0.0.2"
UPSTREAM = "127.0.0.1"
REAL_SERVER = asyncio.start_server
REAL_OPEN = asyncio.open_connection
EXAMPLE_LAN = "192.168.99.17"


class Configuration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "relay.json"
        self.data = {"listen_address": EXAMPLE_LAN, "ports": [40001, 40003],
                     "expected_upstream_uid": os.geteuid() + 1}

    def write(self, data=None):
        self.file.write_text(json.dumps(self.data if data is None else data))
        self.file.chmod(0o600)
        return self.file

    def test_strict_addresses_and_limits(self):
        config = Settings.load(self.write())
        self.assertEqual(config.ports, (40001, 40003))
        for invalid in ("0.0.0.0", "127.0.0.2", "169.254.1.1", "100.64.1.1", "192.0.2.3",
                        "224.1.2.3", "::1", "localhost", "10.0.2.1/24", "172.32.0.1", "255.255.255.255"):
            with self.subTest(address=invalid), self.assertRaises(Error):
                replace(config, listen_address=invalid)
        for changes in ({"ports":[]}, {"ports":[0]}, {"ports":[443]}, {"ports":[True]}, {"ports":[65536]},
                        {"ports":[40001,40001]}, {"ports":list(range(30000,30021))},
                        {"expected_upstream_uid":0}, {"expected_upstream_uid":True},
                        {"expected_upstream_uid":-1}, {"expected_upstream_uid":2**32-1}, {"unknown":1}, {"upstream":"elsewhere"}, {"max_connections":0},
                        {"max_connections":2, "max_connections_per_port":3}, {"idle_timeout_seconds":False},
                        {"connect_timeout_seconds":61}, {"idle_timeout_seconds":86401}):
            with self.subTest(changes=changes), self.assertRaises(Error):
                Settings.load(self.write(self.data | changes))
        with self.assertRaises(Error):
            Settings.load(self.write({k:v for k,v in self.data.items() if k != "expected_upstream_uid"}))
        for ip in ("10.0.0.7", "172.16.0.1", "172.31.255.254", "192.168.3.8"):
            self.assertEqual(replace(config, listen_address=ip).listen_address, ip)

    def test_private_bounded_configuration(self):
        self.write()
        with patch("backend.bynet.ingress.os.geteuid", return_value=os.geteuid()+1), self.assertRaises(Error):
            Settings.load(self.file)
        for mode in (0o400, 0o640, 0o666):
            self.file.chmod(mode)
            with self.assertRaises(Error):
                Settings.load(self.file)
        self.file.chmod(0o600)
        link = self.file.with_suffix(".link")
        link.symlink_to(self.file)
        with self.assertRaises(Error):
            Settings.load(link)
        link.unlink()
        os.link(self.file, link)
        with self.assertRaises(Error):
            Settings.load(self.file)
        link.unlink()
        for invalid in (b"[]", b"{" + b" "*8192 + b"}", b"\xff", b'{"ports":[],"ports":[]}'):
            self.file.write_bytes(invalid)
            with self.assertRaises(Error):
                Settings.load(self.file)

    def test_check_opens_no_sockets(self):
        with patch("scripts.bynet_ingress.serve", side_effect=AssertionError), patch("builtins.print"):
            self.assertEqual(bynet_ingress.main(["--config", str(self.write()), "check"]), 0)

    def test_default_start_runs_only_unprivileged(self):
        config = Settings.load(self.write())
        with (patch.object(Settings, "load", return_value=config),
              patch("scripts.bynet_ingress.serve") as serve, patch("builtins.print")):
            with patch("scripts.bynet_ingress.os.geteuid", return_value=0):
                self.assertEqual(bynet_ingress.main(["--config", str(self.file)]), 2)
                serve.assert_not_called()
            with patch("scripts.bynet_ingress.os.geteuid", return_value=12345):
                self.assertEqual(bynet_ingress.main(["--config", str(self.file)]), 0)
                serve.assert_awaited_once_with(config)

    def test_service_uid_separation(self):
        own_uid = os.geteuid() or 12345
        config = Settings(EXAMPLE_LAN, (40001,), own_uid)
        with patch.object(Settings, "load", return_value=config), patch("builtins.print"):
            with patch("scripts.bynet_ingress.os.geteuid", return_value=own_uid):
                for command in ("check", "start"):
                    with self.subTest(command=command), patch("scripts.bynet_ingress.serve") as serve:
                        self.assertEqual(bynet_ingress.main(["--config", str(self.file), command]), 2)
                        serve.assert_not_called()

    def test_socket_table_requires_exact_accepted_reverse_tuple(self):
        server = _proc_endpoint((UPSTREAM, 40001))
        client = _proc_endpoint((UPSTREAM, 50001))
        other = _proc_endpoint((UPSTREAM, 50002))
        header = b"sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"

        def row(local, remote, state=b"01", uid=b"123", inode=b"567"):
            return b" ".join((b"1:", local, remote, state, b"0:0", b"0:0", b"0", uid, b"0", inode)) + b"\n"

        def lookup(contents):
            with patch("builtins.open", return_value=io.BytesIO(contents)):
                return _accepted_socket_uid(server, client)

        decoys = row(client, server) + row(server, other) + row(server, client, state=b"0A")
        self.assertIsNone(lookup(header + decoys))
        self.assertIsNone(lookup(header + row(server, client, inode=b"0")))
        self.assertEqual(lookup(header + decoys + row(server, client, uid=b"456")), 456)
        for malformed in (header + row(server, client)*2, header + row(server, client, uid=b"?"),
                          header + row(server, client, inode=b"?"), header + row(server, client)[:-1],
                          header.replace(b"uid", b"other"), header + b" " * SOCKET_TABLE_LIMIT):
            with self.assertRaises(OSError):
                lookup(malformed)
        with patch("builtins.open", side_effect=PermissionError), self.assertRaises(OSError):
            _accepted_socket_uid(server, client)


class Transfer(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        if os.geteuid() == 0:
            self.skipTest("Run TCP ingress tests under an unprivileged UID.")
        self.upstreams = []
        self.upstream_tasks = set()
        self.clients = []
        self.relays = []
        self.addAsyncCleanup(self.cleanup)

    async def cleanup(self):
        for relay in self.relays:
            await relay.close()
        for _, writer in self.clients:
            writer.transport.abort()
        for server in self.upstreams:
            server.close()
        for task in self.upstream_tasks:
            task.cancel()
        await asyncio.gather(*self.upstream_tasks, return_exceptions=True)
        for server in self.upstreams:
            await server.wait_closed()

    async def upstream(self, handler=None):
        async def service(reader, writer):
            try:
                if handler:
                    await handler(reader, writer)
                else:
                    while data := await reader.read(CHUNK):
                        writer.write(data)
                        await writer.drain()
            except (OSError, asyncio.CancelledError):
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        def accept(reader, writer):
            task = asyncio.create_task(service(reader, writer))
            self.upstream_tasks.add(task)
            task.add_done_callback(self.upstream_tasks.discard)

        server = await REAL_SERVER(accept, UPSTREAM, 0)
        self.upstreams.append(server)
        return server.sockets[0].getsockname()[1]

    async def start(self, ports, **options):
        return await self.bind(Relay(Settings(EXAMPLE_LAN, tuple(ports),
                                               options.pop("expected_upstream_uid", os.geteuid()), **options)))

    async def bind(self, relay):
        self.relays.append(relay)

        def bind_loopback(callback, host, port, **kwargs):
            self.assertEqual(host, EXAMPLE_LAN)
            self.assertEqual(kwargs["family"], socket.AF_INET)
            return REAL_SERVER(callback, TEST_LISTEN, port, **kwargs)

        with patch("backend.bynet.ingress.asyncio.start_server", new=bind_loopback):
            await relay.start()
        return relay

    async def client(self, port):
        pair = await asyncio.wait_for(REAL_OPEN(TEST_LISTEN, port), 2)
        self.clients.append(pair)
        return pair

    async def denied(self, reader):
        try:
            self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
        except ConnectionResetError:
            pass

    async def echo(self, pair, payload):
        reader, writer = pair
        writer.write(payload)
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(len(payload)), 2), payload)

    async def until(self, condition):
        async def loop():
            while not condition():
                await asyncio.sleep(.005)
        await asyncio.wait_for(loop(), 2)

    async def test_shared_bandwidth_existing_and_new_sessions_both_directions(self):
        port = await self.upstream()
        relay = await self.start((port,), idle_timeout_seconds=3)
        existing = await self.client(port)
        await self.echo(existing, b"unlimited before toggle")
        relay.limiter.configure({"mode":"capped","mbps":1,"minutes":1})
        pairs = [existing] + [await self.client(port) for _ in range(3)]
        started = asyncio.get_running_loop().time()
        payload = b"x" * (24 * 1024)
        # Four upload and four download pumps share the same 1 Mbps budget.
        await asyncio.gather(*(self.echo(pair, payload) for pair in pairs))
        self.assertGreaterEqual(asyncio.get_running_loop().time() - started,
                                len(payload) * len(pairs) * 2 / 125000 - .15)
        relay.limiter.configure({"mode":"unlimited"})
        await self.echo(existing, b"restored without reconnect")
        self.assertIsNone(relay.limiter.timer)

    async def test_exact_port_large_payload_and_half_close(self):
        # The upstream only responds after seeing the client's FIN. Buffering
        # the entire upload inside the relay would defeat backpressure.
        async def reverse(reader, writer):
            body = await reader.read()
            writer.write(body[::-1])
            await writer.drain()

        p1, p2 = await self.upstream(reverse), await self.upstream()
        await self.start((p1, p2))
        reader, writer = await self.client(p1)
        payload = bytes(range(256)) * 8192
        writer.write(payload)
        await writer.drain()
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), payload[::-1])
        await self.echo(await self.client(p2), b"unchanged second port")

    async def test_upstream_half_close_preserves_upload(self):
        received = asyncio.get_running_loop().create_future()

        async def respond_first(reader, writer):
            await reader.readexactly(1)
            writer.write(b"ready")
            writer.write_eof()
            await writer.drain()
            received.set_result(await reader.read())

        port = await self.upstream(respond_first)
        await self.start((port,))
        reader, writer = await self.client(port)
        # One byte crossing the gate proves acceptance before the early FIN.
        writer.write(b"!")
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"ready")
        writer.write(b"after upstream FIN")
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(received, 2), b"after upstream FIN")

    async def test_global_and_per_port_limits_recover(self):
        ports = [await self.upstream() for _ in range(3)]
        relay = await self.start(ports, max_connections=2, max_connections_per_port=1)
        first = await self.client(ports[0])
        await self.echo(first, b"A")
        await self.denied((await self.client(ports[0]))[0])
        second = await self.client(ports[1])
        await self.echo(second, b"B")
        await self.denied((await self.client(ports[2]))[0])
        self.assertEqual(len(relay.sessions), 2)
        first[1].close()
        await self.until(lambda: len(relay.sessions) == 1)
        await self.echo(await self.client(ports[2]), b"C")
        await self.echo(second, b"B kept its connection")

    async def test_idle_only_and_unavailable_upstream(self):
        port = await self.upstream()
        relay = await self.start((port,), idle_timeout_seconds=.35)
        pair = await self.client(port)
        for _ in range(6):
            await self.echo(pair, b"still active")
            await asyncio.sleep(.09)
        await self.denied(pair[0])
        await self.until(lambda: not relay.sessions)
        await self.echo(await self.client(port), b"slot released")
        self.upstreams[0].close()
        await self.denied((await self.client(port))[0])

    async def test_one_way_progress_prevents_idle_expiry(self):
        async def push(reader, writer):
            for _ in range(8):
                writer.write(b"x")
                await writer.drain()
                await asyncio.sleep(.09)

        port = await self.upstream(push)
        await self.start((port,), idle_timeout_seconds=.35)
        reader, _ = await self.client(port)
        self.assertEqual(await asyncio.wait_for(reader.readexactly(8), 3), b"x"*8)

    async def test_atomic_startup_on_occupied_listener(self):
        p1, p2 = await self.upstream(), await self.upstream()
        with socket.socket() as occupied:
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            occupied.bind((TEST_LISTEN, p2))
            occupied.listen(1)
            relay = Relay(Settings(EXAMPLE_LAN, (p1, p2), os.geteuid()))
            with self.assertRaises(OSError):
                await self.bind(relay)
            self.assertFalse(relay.servers)
            self.assertFalse(relay.accepting)
            with self.assertRaises(ConnectionRefusedError):
                await REAL_OPEN(TEST_LISTEN, p1)
        await self.bind(relay)
        await self.echo(await self.client(p1), b"restart after rollback")

    async def test_connect_timeout_and_shutdown_release_sessions(self):
        port = await self.upstream()
        relay = await self.start((port,), connect_timeout_seconds=.15, max_connections=1, max_connections_per_port=1)
        entered, cancelled = asyncio.Event(), asyncio.Event()

        async def stalled(host, upstream_port, **kwargs):
            self.assertEqual((host, upstream_port), (UPSTREAM, port))
            entered.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        with patch("backend.bynet.ingress.asyncio.open_connection", side_effect=stalled):
            reader, _ = await self.client(port)
            await asyncio.wait_for(entered.wait(), 2)
            await self.denied(reader)
            self.assertTrue(cancelled.is_set())
            await self.until(lambda: not relay.sessions)
            entered.clear()
            cancelled.clear()
            reader, _ = await self.client(port)
            await asyncio.wait_for(entered.wait(), 2)
            await relay.close()
            self.assertTrue(cancelled.is_set())
            await self.denied(reader)
        self.assertFalse(relay.sessions)
        self.assertEqual(sum(relay.by_port.values()), 0)
        with self.assertRaises(ConnectionRefusedError):
            await REAL_OPEN(TEST_LISTEN, port)

    async def test_close_releases_both_active_sockets(self):
        closed = asyncio.Event()

        async def watch_close(reader, writer):
            writer.write(await reader.readexactly(1))
            await writer.drain()
            if await reader.read() == b"":
                closed.set()

        port = await self.upstream(watch_close)
        relay = await self.start((port,))
        pair = await self.client(port)
        await self.echo(pair, b"a")
        await asyncio.wait_for(relay.close(), 2)
        await self.denied(pair[0])
        await asyncio.wait_for(closed.wait(), 2)
        self.assertFalse(relay.sessions)
        self.assertEqual(relay.by_port[port], 0)
        with self.assertRaises(ConnectionRefusedError):
            await REAL_OPEN(TEST_LISTEN, port)

    async def test_slow_drain_applies_backpressure_without_capping_duration(self):
        # A controlled destination avoids relying on the kernel TCP window or
        # on an OS-specific minimum amount of data needed to fill its buffers.
        class Reader:
            calls = 0

            async def read(self, size):
                self.calls += 1
                return b"x"*size if self.calls == 1 else b""

        class Writer:
            def __init__(self):
                self.transport = self
                self.size = 0
                self.waiting = asyncio.Event()
                self.resume = asyncio.Event()

            def write(self, data):
                self.size += len(data)

            def get_write_buffer_size(self):
                return self.size

            async def drain(self):
                if self.size:
                    self.waiting.set()
                    await self.resume.wait()

            def write_eof(self):
                pass

            def close(self):
                pass

            async def wait_closed(self):
                pass

        source, destination = Reader(), Writer()
        reverse = asyncio.StreamReader()
        reverse.feed_eof()
        transfer_task = asyncio.create_task(transfer((source, Writer()), (reverse, destination), .25))
        try:
            await asyncio.wait_for(destination.waiting.wait(), 2)
            for _ in range(10):
                await asyncio.sleep(.06)
                destination.size -= 1
                self.assertFalse(transfer_task.done())
                self.assertEqual(source.calls, 1)
            destination.size = 0
            destination.resume.set()
            self.assertTrue(await asyncio.wait_for(transfer_task, 2))
            self.assertEqual(source.calls, 2)
        finally:
            transfer_task.cancel()
            await asyncio.gather(transfer_task, return_exceptions=True)

    async def ownership_denial(self, **options):
        # Both endpoints send immediately. A reject must release both sockets
        # and transmit zero application bytes in either direction.
        observed = asyncio.get_running_loop().create_future()

        async def unverified(reader, writer):
            body = bytearray()
            try:
                writer.write(b"synthetic upstream greeting")
                await writer.drain()
                while data := await reader.read(CHUNK):
                    body.extend(data)
            except OSError:
                pass
            finally:
                observed.set_result(bytes(body))

        port = await self.upstream(unverified)
        relay = await self.start((port,), **options)
        reader, writer = await self.client(port)
        writer.write(b"synthetic client request")
        await writer.drain()
        await self.denied(reader)
        self.assertEqual(await asyncio.wait_for(observed, 2), b"")
        await self.until(lambda: not relay.sessions)
        self.assertEqual(relay.by_port[port], 0)
        return relay

    async def test_real_wrong_owner_gets_no_data_and_greeting_stays_private(self):
        # Production runs worker and relay under distinct UIDs. The untrusted
        # stand-in holds the port under our actual UID.
        await self.ownership_denial(expected_upstream_uid=os.geteuid() + 1)

    async def test_missing_ownership_times_out_and_read_failure_fails_closed(self):
        with patch("backend.bynet.ingress._accepted_socket_uid", return_value=None) as lookup:
            await self.ownership_denial(connect_timeout_seconds=.2)
            self.assertGreaterEqual(lookup.call_count, 2)
        with patch("backend.bynet.ingress._accepted_socket_uid", side_effect=PermissionError):
            await self.ownership_denial()

    async def test_cancelled_verifications_keep_kernel_reads_bounded(self):
        class ConnectedWriter:
            def get_extra_info(self, key):
                port = 40001 if key == "peername" else 50001
                return UPSTREAM, port

        gate = UpstreamOwners()
        writer = ConnectedWriter()
        uid = os.geteuid()
        release = threading.Event()
        entries = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def blocked(*endpoints):
            loop.call_soon_threadsafe(entries.put_nowait, True)
            if not release.wait(3):
                raise OSError("fixture timeout")
            return uid

        with patch("backend.bynet.ingress._accepted_socket_uid", side_effect=blocked) as scans:
            tasks = [asyncio.create_task(gate.verify(writer, 40001, uid)) for _ in range(12)]
            try:
                for _ in range(2):
                    await asyncio.wait_for(entries.get(), 2)
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                next_verify = asyncio.create_task(gate.verify(writer, 40001, uid))
                tasks.append(next_verify)
                await asyncio.sleep(.05)
                self.assertEqual(scans.call_count, 2)
                release.set()
                self.assertTrue(await asyncio.wait_for(next_verify, 2))
                self.assertEqual(scans.call_count, 3)
            finally:
                release.set()
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
