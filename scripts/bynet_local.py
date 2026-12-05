#!/usr/bin/env python3
"""Start or check the private, local ByNet web application."""
from contextlib import closing
import errno
import fcntl
import http.client
import json
import os
from pathlib import Path
import signal
import stat
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from backend.bynet import cli, private
from backend.bynet.errors import Error
from backend.bynet.http import Server
from backend.bynet.state import Store


DEFAULT_STATE = ROOT / ".local" / "bynet-web"
HOST = "127.0.0.1"
JS = ("text/javascript", "application/javascript")
ASSETS = {
    "/static/bynet.css": ("text/css",), "/static/bynet.js": JS,
    "/app/portal.css": ("text/css",), "/app/portal.js": JS, "/app/qr.js": JS,
    "/app/zxing.min.js": JS, "/app/sw.js": JS,
    "/app/manifest.webmanifest": ("application/manifest+json", "application/json"),
    "/app/icon-192.png": ("image/png",), "/app/icon-512.png": ("image/png",),
}


class LaunchError(Exception):
    """Fixed, safe operator-facing error."""


def open_state(path):
    path = path.absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise LaunchError("Choose a private state directory without symbolic links.")
    for parent in reversed(path.parents):
        if not parent.exists():
            parent.mkdir(mode=0o700, exist_ok=True)
    directory = private.directory(path, create=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Serialize first use even when two launchers choose different ports.
        fcntl.flock(fd, fcntl.LOCK_EX)
        database, token = directory / "state.sqlite3", directory / "admin.token"
        if not os.path.lexists(database) and not os.path.lexists(token):
            if any(directory.iterdir()):
                raise LaunchError("Choose an empty private directory or an existing ByNet web state directory.")
            if cli.main(["--state", str(directory), "init"]):
                raise LaunchError("Could not initialize private state.")
        if not database.is_file() or not token.is_file():
            raise LaunchError("Private state is incomplete. Check the directory or choose a new one.")
        info = token.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise LaunchError("The administrator key must be an owner-only regular file with mode 0600.")
        return Store(directory)
    finally:
        os.close(fd)


def fetch(port, path, status, types):
    conn = http.client.HTTPConnection(HOST, port, timeout=2)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        mime = response.headers.get_content_type()
        if response.status != status or mime not in types:
            raise LaunchError(f"Local readiness check failed for {path} (HTTP {response.status}, unexpected response).")
        data = response.read(1024 * 1024 + 1)
        if not data or len(data) > 1024 * 1024:
            raise LaunchError(f"Local readiness check failed for {path} (invalid response size).")
        return data
    finally:
        conn.close()


def check_web(port):
    health = fetch(port, "/health", 200, ("application/json",))
    if json.loads(health).get("status") != "ok":
        raise LaunchError("The local web service has not reported ready.")
    for path, marker in (("/", b'/static/bynet.js'), ("/app/", b'/app/portal.js')):
        if marker not in fetch(port, path, 200, ("text/html",)):
            raise LaunchError(f"The expected ByNet page is missing at {path}.")
    for path, types in ASSETS.items():
        fetch(port, path, 200, types)
    for path in ("/v1/admin/devices", "/v1/client/status"):
        fetch(port, path, 401, ("application/json",))


def report_web(port):
    base = f"http://{HOST}:{port}"
    print(f"Administrator dashboard: {base}/")
    print(f"Device portal:           {base}/app/")
    print("Web interface ready on this computer. Device enforcement is reported in the dashboard.", flush=True)


def start(path, port):
    # This is the actual serving socket. No check-then-bind race and no
    # state mutation when another listener already owns the requested port.
    try:
        server = Server((HOST, port), None)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            raise LaunchError(f"Loopback port {port} is already in use. Choose another --port.") from None
        raise
    with server, closing(open_state(path)) as store:
        server.store = store
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .1}, daemon=True)
        worker.start()
        try:
            check_web(port)
            report_web(port)
            from backend.bynet.admin_auth import read_record
            print("Administrator password configured." if read_record(store) else
                  "Set your administrator password in a separate private terminal using the bynet_admin.py password command.")
            print("VPN runtime was not started. Press Ctrl+C here to stop the local web service.", flush=True)
            worker.join()
        finally:
            server.shutdown()
            worker.join()


def main(argv=None):
    parser = cli.Parser(description=__doc__)
    parser.add_argument("command", nargs="?", choices=("start", "status"), default="start")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE, help="Private web state location (default: .local/bynet-web in this checkout).")
    parser.add_argument("--port", type=int, default=8787, help="IPv4 loopback port (default: 8787).")
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("Invalid port")
    try:
        if args.command == "status":
            check_web(args.port)
            report_web(args.port)
        else:
            start(args.state, args.port)
        return 0
    except KeyboardInterrupt:
        print("Local web command stopped.", flush=True)
        return 0
    except (LaunchError, Error) as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, http.client.HTTPException, ValueError, AttributeError):
        print("Local web service unavailable. Check the state directory and loopback port.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    def stop(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    raise SystemExit(main())
