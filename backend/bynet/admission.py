"""Opt-in local ingress admission. A grant destroys no-traffic evidence.

No authenticated-byte claim: a grant with no subsequent traffic is uncertain.
The operator must enforce the ingress-only TCP path before enabling this pair.
"""
import asyncio
import errno
import os
from pathlib import Path
import socket
import stat
import struct
import threading
import time

from .errors import require
from .state import MAX_DEVICES

MAGIC = b"BNA1"
WIRE_SIZE = 6
GRANTED = b"\x01"
DEADLINE = 1.0
BACKLOG = 64
ACCEPT_RETRY_DELAY = .25
RETRYABLE_ACCEPT_ERRORS = {
    errno.EINTR, errno.EAGAIN, errno.ECONNABORTED, errno.EMFILE, errno.ENFILE,
    errno.ENOBUFS, errno.ENOMEM,
}


def configuration(path, uid, gid=None):
    require(type(path) is str and path.startswith("/") and "\0" not in path
            and str(Path(path)) == path and ".." not in Path(path).parts
            and len(os.fsencode(path)) <= 100 and Path(path).name not in ("", "."),
            "configuration", "Invalid admission configuration.")
    require(type(uid) is int and 1 <= uid < 0xffffffff,
            "configuration", "Invalid admission configuration.")
    if gid is not None:
        require(type(gid) is int and 0 <= gid < 0xffffffff,
                "configuration", "Invalid admission configuration.")


def peer_uid(sock):
    return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def parent_fd(path, owner, gid=None):
    """Pin a service-owned 0750 directory under root-owned, nonwritable ancestry.

    Provisioning is an operator task. Never create directories or follow links.
    """
    parts = Path(path).parent.parts
    require(len(parts) > 1, "configuration", "Unsafe admission directory.")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for index, part in enumerate(parts):
            if index:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            leaf = index == len(parts) - 1
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == (owner if leaf else 0)
                    and (stat.S_IMODE(info.st_mode) == 0o750 if leaf else not info.st_mode & 0o022)
                    and (not leaf or gid is None or info.st_gid == gid),
                    "configuration", "Unsafe admission directory.")
        return fd
    except BaseException:
        os.close(fd)
        raise


def request_bytes(port):
    require(type(port) is int and 1024 <= port <= 65535)
    return MAGIC + struct.pack("!H", port)


def request_port(raw):
    require(type(raw) is bytes and len(raw) == WIRE_SIZE and raw[:4] == MAGIC)
    port = struct.unpack("!H", raw[4:])[0]
    require(1024 <= port <= 65535)
    return port


class Gate:
    """One independent commit, serialized with controller/policy DB writers."""

    def __init__(self, store, port_start, config_hash):
        require(type(port_start) is int and 1024 <= port_start <= 65536 - MAX_DEVICES)
        require(type(config_hash) is str and len(config_hash) == 64
                and all(c in "0123456789abcdef" for c in config_hash))
        self.store, self.port_start, self.config_hash = store, port_start, config_hash

    def grant(self, port):
        require(type(port) is int and self.port_start <= port < self.port_start + MAX_DEVICES)
        store = self.store
        with store.lock:
            require(not store.db.in_transaction, "epoch", "Admission requires its own commit.", 503)
            with store.transaction():
                now = store.now()
                row = store.db.execute("SELECT * FROM devices WHERE slot=?", (port - self.port_start,)).fetchone()
                require(row is not None and row["current_epoch"] is not None)
                epoch = store.db.execute("SELECT * FROM epochs WHERE id=? AND device_id=?",
                                         (row["current_epoch"], row["id"])).fetchone()
                require(epoch is not None and epoch["closed"] == epoch["uncertain"] == 0
                        and epoch["closed_at"] is None and epoch["stop_reason"] is None
                        and all(type(epoch[k]) is int and epoch[k] >= 0 for k in ("up", "down"))
                        and store.db.execute("SELECT COUNT(*) FROM epochs WHERE device_id=? AND closed=0",
                                             (row["id"],)).fetchone()[0] == 1
                        and not row["fault"] and not row["time_fault"]
                        and store.policy(row, now) == "active"
                        and row["runtime_revision"] == row["revision"]
                        and row["lease_until"] is not None and 0 < row["lease_until"] - now <= 8
                        and row["runtime_config_hash"] == self.config_hash)
                # This is deliberately allowed after an earlier grant too. No
                # marker is recreated and no grant is cached across sockets.
                store.invalidate_untouched(row["current_epoch"])
        # A caller may reply affirmatively ONLY after this function returns.


class Server:
    """One service thread/active client, bounded backlog and request deadline.

    Owns its Store connection. A stalled fsync cannot spawn more workers; late
    commits never receive a grant. Shutdown may leave this daemon finishing its
    own transaction, but it cannot touch the controller's connection or reply.
    """

    def __init__(self, path, ingress_uid, gid, store_factory, port_start, config_hash, *, reclaim_stale=False):
        configuration(path, ingress_uid, gid)
        self.path, self.ingress_uid, self.gid = path, ingress_uid, gid
        self.store_factory, self.port_start, self.config_hash = store_factory, port_start, config_hash
        self.reclaim_stale = reclaim_stale
        self.stop = threading.Event()
        self.accept_failed = threading.Event()
        self.listener = self.thread = self.active = None
        self.directory = self.inode = None

    def _remove_stale(self, name, info):
        # The controller opts in only while holding its exclusive runtime lock.
        # A live socket, unknown file, or ambiguous error is never replaced.
        require(self.reclaim_stale and stat.S_ISSOCK(info.st_mode)
                and info.st_uid == os.geteuid() and info.st_gid == self.gid
                and stat.S_IMODE(info.st_mode) == 0o660,
                "configuration", "Admission destination already exists.")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(.2)
            try:
                probe.connect(f"/proc/self/fd/{self.directory}/{name}")
            except ConnectionRefusedError:
                pass
            else:
                require(False, "configuration", "Admission destination already exists.")
        current = os.stat(name, dir_fd=self.directory, follow_symlinks=False)
        require((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino)
                and stat.S_ISSOCK(current.st_mode))
        os.unlink(name, dir_fd=self.directory)

    def start(self):
        require(self.listener is None and not self.stop.is_set())
        require(hasattr(socket, "SO_PEERCRED") and os.geteuid() != 0
                and self.ingress_uid != os.geteuid(), "configuration", "Separate unprivileged service UIDs required.")
        self.directory = parent_fd(self.path, os.geteuid(), self.gid)
        store = None
        try:
            name = Path(self.path).name
            try:
                existing = os.stat(name, dir_fd=self.directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                self._remove_stale(name, existing)
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.listener.bind(f"/proc/self/fd/{self.directory}/{name}")
            info = os.stat(name, dir_fd=self.directory, follow_symlinks=False)
            self.inode = (info.st_dev, info.st_ino)
            os.chown(name, -1, self.gid, dir_fd=self.directory, follow_symlinks=False)
            os.chmod(name, 0o660, dir_fd=self.directory, follow_symlinks=False)
            self.listener.listen(BACKLOG)
            self.listener.settimeout(.1)
            store = self.store_factory()
            gate = Gate(store, self.port_start, self.config_hash)
            self.thread = threading.Thread(target=self._run, args=(gate, self.listener), daemon=True,
                                           name="bynet-admission")
            self.thread.start()
        except BaseException:
            if store is not None:
                store.close()
            self.close()
            raise

    def _serve(self, conn, gate):
        deadline = time.monotonic() + DEADLINE
        try:
            require(peer_uid(conn) == self.ingress_uid)
            raw = b""
            # EOF is mandatory: extra bytes, pipelining and truncation fail.
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0 and not self.stop.is_set())
                conn.settimeout(remaining)
                chunk = conn.recv(WIRE_SIZE + 1 - len(raw))
                if not chunk:
                    break
                raw += chunk
                require(len(raw) <= WIRE_SIZE)
            port = request_port(raw)
            require(time.monotonic() < deadline and not self.stop.is_set())
            gate.grant(port)
            remaining = deadline - time.monotonic()
            require(remaining > 0 and not self.stop.is_set())
            conn.settimeout(remaining)
            conn.sendall(GRANTED)
        except Exception:
            # Generic EOF denial. No data, identities, paths or exceptions logged.
            pass

    def healthy(self):
        return (self.thread is not None and self.thread.is_alive()
                and not self.stop.is_set() and not self.accept_failed.is_set())

    def _run(self, gate, listener):
        try:
            while not self.stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    self.accept_failed.clear()
                    continue
                except OSError as exc:
                    self.accept_failed.set()
                    if self.stop.is_set() or exc.errno not in RETRYABLE_ACCEPT_ERRORS:
                        break
                    self.stop.wait(ACCEPT_RETRY_DELAY)
                    continue
                self.accept_failed.clear()
                with conn:
                    self.active = conn
                    try:
                        self._serve(conn, gate)
                    finally:
                        self.active = None
        except Exception:
            pass
        finally:
            self.accept_failed.set()
            # Release pending clients when a terminal fault leaves nobody accepting.
            # Only the owning controller removes the inode-checked socket path.
            try:
                listener.close()
            except OSError:
                pass
            finally:
                gate.store.close()

    def close(self):
        self.stop.set()
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        conn = self.active
        if conn is not None:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self.thread is not None and self.thread.ident is not None:
            self.thread.join(timeout=DEADLINE + .2)
        if self.directory is not None:
            try:
                if self.inode is not None:
                    name = Path(self.path).name
                    try:
                        info = os.stat(name, dir_fd=self.directory, follow_symlinks=False)
                        if (info.st_dev, info.st_ino) == self.inode and stat.S_ISSOCK(info.st_mode):
                            os.unlink(name, dir_fd=self.directory)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(self.directory)
                self.directory = self.inode = None


async def granted(path, worker_uid, port):
    """One request per already-connected/UID-verified upstream; never retry."""
    configuration(path, worker_uid)
    writer = None
    directory = None
    try:
        async with asyncio.timeout(DEADLINE):
            directory = parent_fd(path, worker_uid)
            name = Path(path).name
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(stat.S_ISSOCK(info.st_mode) and info.st_uid == worker_uid
                    and stat.S_IMODE(info.st_mode) == 0o660)
            reader, writer = await asyncio.open_unix_connection(f"/proc/self/fd/{directory}/{name}", limit=2)
            require(peer_uid(writer.get_extra_info("socket")) == worker_uid)
            writer.write(request_bytes(port))
            writer.write_eof()
            await writer.drain()
            # EOF prevents accepting a valid prefix of a malformed response.
            return await reader.readexactly(1) == GRANTED and await reader.read(1) == b""
    except Exception:
        return False
    finally:
        if writer is not None:
            writer.transport.abort()
        if directory is not None:
            os.close(directory)
