"""Fixed-port TCP ingress for authenticated, loopback-only ByNet data workers."""
import asyncio
from collections import Counter
from dataclasses import dataclass
from functools import partial
import io
import ipaddress
import os
import socket
import stat
import sys

from . import private
from .bandwidth import Control, Limiter, QUANTUM, control_config
from .errors import Error, require


RFC1918 = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
CHUNK = 32 * 1024
CONFIG_LIMIT = 8192
SOCKET_TABLE_LIMIT = 2 * 1024 * 1024


@dataclass(frozen=True)
class Settings:
    listen_address: str
    ports: tuple[int, ...]
    expected_upstream_uid: int
    max_connections: int = 512
    max_connections_per_port: int = 64
    connect_timeout_seconds: float = 3
    idle_timeout_seconds: float = 300
    bandwidth_socket: str | None = None
    bandwidth_api_uid: int | None = None
    bandwidth_socket_gid: int | None = None
    admission_socket: str | None = None

    def __post_init__(self):
        def valid(condition):
            require(condition, "configuration", "Invalid ingress configuration.")

        control = (self.bandwidth_socket, self.bandwidth_api_uid, self.bandwidth_socket_gid)
        valid(all(v is None for v in control) or all(v is not None for v in control))
        if self.bandwidth_socket is not None:
            control_config(*control)
        if self.admission_socket is not None:
            from .admission import configuration
            configuration(self.admission_socket, self.expected_upstream_uid)
        valid(type(self.listen_address) is str)
        try:
            address = ipaddress.IPv4Address(self.listen_address)
        except ipaddress.AddressValueError:
            raise Error("configuration", "An exact private LAN IPv4 address is required.") from None
        valid(any(address in subnet and address not in (subnet.network_address, subnet.broadcast_address)
                  for subnet in RFC1918))
        valid(type(self.ports) is tuple and 1 <= len(self.ports) <= 20)
        valid(all(type(port) is int and 1024 <= port <= 65535 for port in self.ports))
        valid(len(set(self.ports)) == len(self.ports))
        valid(type(self.expected_upstream_uid) is int and 1 <= self.expected_upstream_uid < 0xffffffff)
        valid(type(self.max_connections) is int and 1 <= self.max_connections <= 4096)
        valid(type(self.max_connections_per_port) is int and 1 <= self.max_connections_per_port <= self.max_connections)
        for value, maximum in ((self.connect_timeout_seconds, 60), (self.idle_timeout_seconds, 86400)):
            valid(type(value) in (float, int) and 0.1 <= value <= maximum)

    @classmethod
    def load(cls, path):
        # Check the exact file descriptor we will read. O_NONBLOCK lets us
        # reject a FIFO without waiting for a writer.
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                        "configuration", "Ingress configuration must be a service-owned regular file with mode 0600.")
                with os.fdopen(fd, "rb", closefd=False) as config:
                    raw = config.read(CONFIG_LIMIT + 1)
            finally:
                os.close(fd)
            require(len(raw) <= CONFIG_LIMIT, "configuration", "Ingress configuration is too large.")
            data = private.decode(raw.decode("utf-8"))
        except (OSError, UnicodeError):
            raise Error("configuration", "Cannot read ingress configuration safely.") from None
        required = {"listen_address", "ports", "expected_upstream_uid"}
        optional = {"max_connections", "max_connections_per_port", "connect_timeout_seconds", "idle_timeout_seconds",
                    "bandwidth_socket", "bandwidth_api_uid", "bandwidth_socket_gid", "admission_socket"}
        require(required <= data.keys() <= required | optional and type(data["ports"]) is list,
                "configuration", "Invalid ingress configuration.")
        data["ports"] = tuple(data["ports"])
        if type(data.get("max_connections")) is int:
            data.setdefault("max_connections_per_port", min(cls.max_connections_per_port, data["max_connections"]))
        return cls(**data)


def _proc_endpoint(endpoint):
    # Linux prints the IPv4 word in host byte order, and the port in hex.
    address, port = endpoint
    if address != "127.0.0.1" or not 1 <= port <= 65535:
        raise OSError("Unexpected upstream endpoint.")
    word = int.from_bytes(socket.inet_pton(socket.AF_INET, address), sys.byteorder)
    return f"{word:08X}:{port:04X}".encode("ascii")


def _accepted_socket_uid(server, client):
    """Inspect only the server half of this connection in our network namespace."""
    with open("/proc/self/net/tcp", "rb") as table:
        raw = table.read(SOCKET_TABLE_LIMIT + 1)
    if len(raw) > SOCKET_TABLE_LIMIT:
        raise OSError("Socket ownership table exceeds the limit.")
    lines = io.BytesIO(raw)
    header = lines.readline().split()
    expected_header = b"sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
    if header[:12] != expected_header.split() or not raw.endswith(b"\n"):
        raise OSError("Unsupported socket ownership table.")
    uid = None
    matched = False
    for line in lines:
        fields = line.split(None, 10)
        if fields[1:4] != [server, client, b"01"]:
            continue
        if matched:
            raise OSError("Ambiguous socket ownership.")
        matched = True
        if len(fields) < 10 or not fields[7].isdigit() or not fields[9].isdigit():
            raise OSError("Invalid socket ownership record.")
        if int(fields[9]) == 0:
            # Handshake completed but the accepted socket has no inode yet.
            continue
        uid = int(fields[7])
    return uid


class UpstreamOwners:
    """Bound Linux socket-table scans, including scans abandoned by a client."""

    def __init__(self):
        self.scan_slots = asyncio.Semaphore(2)

    def _finished(self, future):
        self.scan_slots.release()
        if not future.cancelled():
            future.exception()

    async def verify(self, writer, port, expected_uid):
        server = writer.get_extra_info("peername")
        client = writer.get_extra_info("sockname")
        if server != ("127.0.0.1", port) or not client or client == server:
            return False
        endpoints = _proc_endpoint(server), _proc_endpoint(client)
        loop = asyncio.get_running_loop()
        while True:
            await self.scan_slots.acquire()
            try:
                scan = loop.run_in_executor(None, _accepted_socket_uid, *endpoints)
            except BaseException:
                self.scan_slots.release()
                raise
            # Keep the slot until the underlying read finishes even if this
            # session times out. Cancelled lookups cannot queue more reads.
            scan.add_done_callback(self._finished)
            uid = await asyncio.shield(scan)
            if uid is not None:
                return uid == expected_uid
            await asyncio.sleep(.025)


async def transfer(client, upstream, idle_timeout, limiter=None):
    """Pump both ways. A TCP FIN closes just that write side."""
    loop = asyncio.get_running_loop()
    last_progress = loop.time()
    draining = {}
    pacing = set()

    async def pump(reader, writer):
        nonlocal last_progress
        while data := await reader.read(CHUNK):
            last_progress = loop.time()
            # One bounded pending chunk per direction; no payload queue.
            piece_size = QUANTUM if limiter and limiter.mbps is not None else CHUNK
            for offset in range(0, len(data), piece_size):
                chunk = data[offset:offset + piece_size]
                if limiter and limiter.mbps is not None:
                    pacing.add(writer)
                    try:
                        await limiter.acquire(len(chunk))
                    finally:
                        pacing.discard(writer)
                        last_progress = loop.time()
                writer.write(chunk)
                draining[writer] = writer.transport.get_write_buffer_size()
                try:
                    await writer.drain()
                finally:
                    draining.pop(writer, None)
                last_progress = loop.time()
        writer.write_eof()
        await writer.drain()

    async def idle():
        nonlocal last_progress
        while True:
            remaining = last_progress + idle_timeout - loop.time()
            if remaining > 0:
                await asyncio.sleep(remaining)
                continue
            # A slow receiver can make progress while drain() is still
            # waiting for the low watermark. Count that progress as activity.
            advanced = bool(pacing)
            for writer, previous in draining.items():
                current = writer.transport.get_write_buffer_size()
                if current < previous:
                    draining[writer] = current
                    advanced = True
            if not advanced:
                return
            last_progress = loop.time()

    forwards = {asyncio.create_task(pump(client[0], upstream[1])),
                asyncio.create_task(pump(upstream[0], client[1]))}
    timer = asyncio.create_task(idle())
    children = forwards | {timer}
    try:
        # Keep the surviving direction after a FIN. A reset or idle expiry
        # terminates the pair even if the other writer is under backpressure.
        while forwards:
            ready, _ = await asyncio.wait(forwards | {timer}, return_when=asyncio.FIRST_COMPLETED)
            if timer in ready:
                return False
            for task in ready:
                task.result()
                forwards.remove(task)
        # After both FINs, flush the last bytes under the same idle policy.
        # A slowly draining peer can finish beyond one idle interval.
        writers = (client[1], upstream[1])
        for writer in writers:
            writer.close()
            draining[writer] = writer.transport.get_write_buffer_size()
        flush = asyncio.gather(*(writer.wait_closed() for writer in writers))
        children.add(flush)
        ready, _ = await asyncio.wait((flush, timer), return_when=asyncio.FIRST_COMPLETED)
        if flush in ready:
            flush.result()
            return True
        return False
    finally:
        for task in children:
            task.cancel()
        await asyncio.gather(*children, return_exceptions=True)


class Relay:
    def __init__(self, settings):
        self.settings = settings
        self.servers = []
        self.sessions = set()
        self.by_port = Counter()
        self.accepting = False
        self.lifecycle = asyncio.Lock()
        self.owners = UpstreamOwners()
        self.limiter = None
        self.control = None

    async def start(self):
        async with self.lifecycle:
            if self.servers:
                raise RuntimeError("Ingress already started.")
            try:
                self.limiter = Limiter(2 * self.settings.max_connections)
                if self.settings.bandwidth_socket is not None:
                    self.control = Control(self.limiter, self.settings.bandwidth_socket,
                                           self.settings.bandwidth_api_uid, self.settings.bandwidth_socket_gid)
                    await self.control.start()
                for port in self.settings.ports:
                    server = await asyncio.start_server(
                        partial(self._accept, port), self.settings.listen_address, port,
                        family=socket.AF_INET, flags=socket.AI_NUMERICHOST, limit=CHUNK,
                        start_serving=False, reuse_address=True, reuse_port=False,
                        backlog=min(128, self.settings.max_connections_per_port))
                    self.servers.append(server)
                for server in self.servers:
                    await server.start_serving()
                self.accepting = True
            except BaseException:
                await self._shutdown()
                raise

    def _accept(self, port, reader, writer):
        # Synchronous check and reservation: a burst cannot overbook the last
        # slot by interleaving before an upstream connect has returned.
        if (not self.accepting or len(self.sessions) >= self.settings.max_connections
                or self.by_port[port] >= self.settings.max_connections_per_port):
            writer.transport.abort()
            return
        self.by_port[port] += 1
        task = asyncio.create_task(self._session(port, reader, writer))
        self.sessions.add(task)
        task.add_done_callback(partial(self._release, port, writer))

    def _release(self, port, writer, task):
        # Cancellation may happen before _session executes its first line.
        writer.transport.abort()
        self.sessions.remove(task)
        self.by_port[port] -= 1
        if not task.cancelled() and task.exception() is not None:
            # Never include peer, port, exception, payload, or transport repr.
            asyncio.get_running_loop().call_exception_handler({"message": "ByNet ingress session failed."})

    async def _session(self, port, reader, writer):
        writers = [writer]
        try:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.settings.connect_timeout_seconds
            upstream = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port, family=socket.AF_INET,
                                        local_addr=("127.0.0.1", 0), flags=socket.AI_NUMERICHOST, limit=CHUNK),
                timeout=self.settings.connect_timeout_seconds)
            writers.append(upstream[1])
            # Neither direction may write a byte before this already-open
            # connection has been attributed to the dedicated worker UID.
            if not await asyncio.wait_for(
                    self.owners.verify(upstream[1], port, self.settings.expected_upstream_uid),
                    timeout=min(1, deadline - loop.time())):
                return
            if self.settings.admission_socket is not None:
                from .admission import granted
                if not await asyncio.wait_for(
                        granted(self.settings.admission_socket, self.settings.expected_upstream_uid, port),
                        timeout=max(.001, deadline - loop.time())):
                    return
                # Keep this exact TCP stream. It cannot become a replacement
                # worker's stream if a port is reused while the grant is pending.
            for output in writers:
                output.transport.set_write_buffer_limits(high=2 * CHUNK, low=CHUNK)
            await transfer((reader, writer), upstream, self.settings.idle_timeout_seconds, self.limiter)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            for output in writers:
                output.transport.abort()

    async def _shutdown(self):
        self.accepting = False
        if self.control:
            await self.control.close()
            self.control = None
        if self.limiter:
            self.limiter.close()
        for server in self.servers:
            server.close()
        tasks = list(self.sessions)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for server in self.servers:
            await server.wait_closed()
        self.servers.clear()

    async def close(self):
        async with self.lifecycle:
            await self._shutdown()
