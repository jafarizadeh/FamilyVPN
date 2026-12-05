"""Linux worker lease guard; private pipe input only, no logs or persisted PIDs.

Each Xray child dies if its guard dies (PR_SET_PDEATHSIG). A controller EOF,
stall or missing lease also terminates the child. No external process is signaled.
"""
import ctypes
import os
import selectors
import signal
import struct
import subprocess
import sys
import time

MAX_LEASE = 8.0
EXPIRED = 10
ENGINE_EXITED = 20


def parent_death(parent):
    def apply():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(125)
    return apply


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=.25)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=1)


def run(command, lease_fd=0):
    # The guard is a separate, single-threaded interpreter. preexec_fn is only
    # used here, never in the multithreaded HTTP/controller process.
    if not sys.platform.startswith("linux"):
        return 2
    child = None
    result = 0
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(lease_fd, False)
        selector.register(lease_fd, selectors.EVENT_READ)
        pending = b""
        deadline = 0.0
        while True:
            now = time.monotonic()
            if child is not None:
                if child.poll() is not None:
                    result = ENGINE_EXITED
                    break
                if now >= deadline:
                    result = EXPIRED
                    break
            if child is None and not selector.select(MAX_LEASE):
                break
            events = selector.select(min(.05, max(0, deadline - now))) if child else [(None, None)]
            if not events:
                continue
            raw = os.read(lease_fd, 4096)
            if not raw:
                break
            pending += raw
            if len(pending) > 4096:
                break
            while len(pending) >= 8:
                proposed = struct.unpack("!d", pending[:8])[0]
                pending = pending[8:]
                now = time.monotonic()
                if not now < proposed <= now + MAX_LEASE:
                    return 2
                deadline = proposed
            if child is None and deadline > time.monotonic():
                child = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         preexec_fn=parent_death(os.getpid()), close_fds=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        return 2
    finally:
        selector.close()
        if child is not None:
            stop(child)
    return result


def main():
    return run(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
