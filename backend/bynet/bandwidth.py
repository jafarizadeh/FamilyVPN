"""Ephemeral aggregate ciphertext pacing and optional Linux local control.

No persisted policy, traffic inspection, worker changes, or network rules.
All limiter methods run on the relay event loop.
"""
import asyncio
from collections import deque
import json
import math
import os
from pathlib import Path
import socket
import stat
import struct
import time

from .errors import Error, require
from .private import decode

QUANTUM = 4096
WIRE_LIMIT = 512
DEADLINE = 1.0


def policy(data):
    require(type(data) is dict)
    if data == {"mode": "unlimited"}:
        return None, None
    require(set(data) == {"mode", "mbps", "minutes"} and data["mode"] == "capped")
    require(type(data["mbps"]) is int and 1 <= data["mbps"] <= 1000)
    require(type(data["minutes"]) is int and 1 <= data["minutes"] <= 240)
    return data["mbps"], data["minutes"]


class Limiter:
    """FIFO 4 KiB grants, up to 2 ms of burst credit, two pumps/session."""

    def __init__(self, max_waiters, *, loop=None):
        self.loop = loop or asyncio.get_running_loop()
        self.max_waiters = max_waiters
        self.queue = deque()
        self.timer = None
        self.mbps = self.expires = None
        self.tokens = 0
        self.updated = self.loop.time()

    def configure(self, data):
        mbps, minutes = policy(data)
        self.mbps = mbps
        self.expires = self.loop.time() + minutes * 60 if mbps else None
        # Never accumulate credits while unlimited; a cap starts empty.
        self.tokens = 0
        self.updated = self.loop.time()
        self._run()
        return self.status()

    def status(self):
        self._run()
        return {"mode": "capped" if self.mbps else "unlimited", "mbps": self.mbps,
                "remaining_seconds": math.ceil(max(0, self.expires - self.loop.time()))
                if self.expires is not None else None}

    def _run(self):
        if self.timer:
            self.timer.cancel()
            self.timer = None
        now = self.loop.time()
        if self.expires is not None and now >= self.expires:
            self.mbps = self.expires = None
        if self.mbps is None:
            while self.queue:
                _, future = self.queue.popleft()
                if not future.done():
                    future.set_result(None)
            self.tokens = 0
            self.updated = now
            return
        rate = self.mbps * 125000
        # Permit a bounded two-millisecond burst at high rates so scheduler
        # resolution does not impose a one-quantum-per-wakeup rate ceiling.
        capacity = max(QUANTUM, rate * .002)
        self.tokens = min(capacity, self.tokens + max(0, now - self.updated) * rate)
        self.updated = now
        while self.queue:
            size, future = self.queue[0]
            if future.done():
                self.queue.popleft()
                continue
            if self.tokens + 1e-7 < size:
                break
            self.tokens = max(0, self.tokens - size)
            self.queue.popleft()
            future.set_result(None)
        delay = self.expires - now
        if self.queue:
            delay = min(delay, max(0, (self.queue[0][0] - self.tokens) / rate))
        self.timer = self.loop.call_later(max(1e-6, delay), self._run)

    async def acquire(self, size):
        if not 0 < size <= QUANTUM:
            raise ValueError("Invalid pacing quantum.")
        # No timer, sleep, future or scheduler yield on the normal default path.
        if self.mbps is None:
            return
        if len(self.queue) >= self.max_waiters:
            raise RuntimeError("Pacing capacity exceeded.")
        future = self.loop.create_future()
        entry = (size, future)
        self.queue.append(entry)
        self._run()
        try:
            await future
        finally:
            if entry in self.queue:
                self.queue.remove(entry)
                self._run()

    def close(self):
        self.configure({"mode": "unlimited"})


def control_config(path, uid, gid=None):
    require(type(path) is str and path.startswith("/") and "\0" not in path
            and len(os.fsencode(path)) <= 100, "configuration", "Invalid bandwidth control configuration.")
    require(type(uid) is int and 0 <= uid < 0xffffffff,
            "configuration", "Invalid bandwidth control configuration.")
    if gid is not None:
        require(type(gid) is int and 0 <= gid < 0xffffffff,
                "configuration", "Invalid bandwidth control configuration.")


def checked_parent(path, owner):
    path = Path(path)
    require(all(not p.is_symlink() for p in (path, *path.parents)),
            "configuration", "Unsafe bandwidth socket path.")
    info = path.parent.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner
            and stat.S_IMODE(info.st_mode) == 0o750,
            "configuration", "Bandwidth socket needs an owner-controlled directory with mode 0750.")
    return info


def peer_uid(sock):
    return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def wire(data):
    return json.dumps(data, separators=(",", ":"), allow_nan=False).encode() + b"\n"


class Control:
    """At most four clients, one small request each, one absolute deadline."""

    def __init__(self, limiter, path, api_uid, gid):
        control_config(path, api_uid, gid)
        self.limiter, self.path, self.api_uid, self.gid = limiter, path, api_uid, gid
        self.server = None
        self.tasks = set()
        self.inode = None

    async def start(self):
        require(hasattr(socket, "SO_PEERCRED"), "configuration", "Linux peer credentials required.")
        info = checked_parent(self.path, os.geteuid())
        require(info.st_gid == self.gid and not os.path.lexists(self.path),
                "configuration", "Bandwidth socket directory group or destination is invalid.")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(self.path)
            self.inode = os.lstat(self.path).st_ino
            os.chown(self.path, -1, self.gid)
            os.chmod(self.path, 0o660)
            sock.setblocking(False)
            self.server = await asyncio.start_unix_server(self._accept, sock=sock, limit=WIRE_LIMIT,
                                                         backlog=4)
        except BaseException:
            sock.close()
            await self.close()
            raise

    def _accept(self, reader, writer):
        if len(self.tasks) >= 4:
            writer.transport.abort()
            return
        task = asyncio.create_task(self._bounded(reader, writer))
        self.tasks.add(task)
        def finished(done):
            # Cancellation can precede the coroutine's first instruction.
            writer.transport.abort()
            self.tasks.discard(done)
        task.add_done_callback(finished)

    async def _bounded(self, reader, writer):
        try:
            await asyncio.wait_for(self._request(reader, writer), DEADLINE)
        except Exception:
            # Never log request data, peers, paths or exceptions.
            pass

    async def _request(self, reader, writer):
        require(peer_uid(writer.get_extra_info("socket")) == self.api_uid)
        raw = await reader.readline()
        require(len(raw) <= WIRE_LIMIT and raw.endswith(b"\n"))
        data = decode(raw)
        if data == {"op": "status"}:
            result = self.limiter.status()
        else:
            require(set(data) == {"op", "policy"} and data["op"] == "set")
            result = self.limiter.configure(data["policy"])
        writer.write(wire(result))
        await writer.drain()

    async def close(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if self.inode is not None:
            try:
                if os.lstat(self.path).st_ino == self.inode:
                    os.unlink(self.path)
            except FileNotFoundError:
                pass
            self.inode = None


class Client:
    """Private API bridge; verifies relay identity; never retries mutations."""

    def __init__(self, path, relay_uid):
        control_config(path, relay_uid)
        self.path, self.relay_uid = path, relay_uid

    def request(self, data=None):
        if data is not None:
            policy(data)
        try:
            checked_parent(self.path, self.relay_uid)
            info = os.lstat(self.path)
            require(stat.S_ISSOCK(info.st_mode) and info.st_uid == self.relay_uid
                    and stat.S_IMODE(info.st_mode) == 0o660)
            deadline = time.monotonic() + DEADLINE
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(DEADLINE)
                sock.connect(self.path)
                require(peer_uid(sock) == self.relay_uid)
                sock.settimeout(max(.001, deadline - time.monotonic()))
                sock.sendall(wire({"op": "status"} if data is None else {"op": "set", "policy": data}))
                raw = bytearray()
                while not raw.endswith(b"\n"):
                    require(len(raw) < WIRE_LIMIT and time.monotonic() < deadline)
                    sock.settimeout(max(.001, deadline - time.monotonic()))
                    chunk = sock.recv(WIRE_LIMIT - len(raw))
                    require(bool(chunk))
                    raw.extend(chunk)
            result = decode(raw)
            require(set(result) == {"mode", "mbps", "remaining_seconds"})
            if result["mode"] == "unlimited":
                require(result["mbps"] is None and result["remaining_seconds"] is None)
            else:
                require(result["mode"] == "capped" and type(result["mbps"]) is int
                        and 1 <= result["mbps"] <= 1000 and type(result["remaining_seconds"]) is int
                        and 0 <= result["remaining_seconds"] <= 14400)
            return result
        except (Error, OSError, ValueError):
            raise Error("bandwidth_unavailable", "Bandwidth control unavailable; write outcome may be unknown. Refresh status before retrying.", 503) from None
