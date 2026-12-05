"""Bounded loopback APIs with a separate customer-only route boundary."""
import http.server
import json
from pathlib import Path
import re
import socket
import sys
import threading
import time

from .errors import Error, require
from . import private, profile

MAX_BODY = 16384
ID = r"[a-f0-9]{32}"
CLIENT_ASSETS = (
    ("index.html", "text/html; charset=utf-8"), ("portal.css", "text/css; charset=utf-8"),
    ("portal.js", "text/javascript; charset=utf-8"), ("qr.js", "text/javascript; charset=utf-8"),
    ("zxing.min.js", "text/javascript; charset=utf-8"), ("sw.js", "text/javascript; charset=utf-8"),
    ("manifest.webmanifest", "application/manifest+json"), ("icon-192.png", "image/png"),
    ("icon-512.png", "image/png"), ("zxing-license.txt", "text/plain; charset=utf-8"),
    ("vazirmatn-regular.woff2", "font/woff2"), ("vazirmatn-semibold.woff2", "font/woff2"),
    ("vazirmatn-bold.woff2", "font/woff2"), ("vazirmatn-license.txt", "text/plain; charset=utf-8"),
)
PUBLIC_GET_PATHS = frozenset(("/app", "/app/", "/v1/client/status", "/v1/client/profile")) | frozenset(
    "/app/" + name for name, _ in CLIENT_ASSETS)
SUBSCRIPTION_PATH = re.compile(r"/s/([A-Za-z0-9_-]{43})/(profile[.]json|status)")


# The public loopback firewall requires actual socket owner metadata. Closing
# a socket with data still in the kernel send queue can orphan the socket and
# drop its remaining packets, even when sendall() already returned.
PUBLIC_DRAIN_SECONDS = 2.0
PUBLIC_DRAIN_POLL_SECONDS = 0.01


def pending_output(sock):
    """Linux SIOCOUTQ: bytes queued but not cumulatively acknowledged."""
    from array import array
    import fcntl
    import termios
    pending = array("i", [0])
    fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, pending, True)
    return pending[0]


def drain_public_response(sock):
    """Half-close and retain the accepted socket until ACK or bounded timeout.

    Never wait for new application input, retry a request, change its content,
    or claim delivery on timeout. The calling worker retains its existing slot
    and closes the socket in a finally block. Non-Linux hosts retain the usual
    shutdown behavior; the production target is Linux.
    """
    try:
        sock.shutdown(socket.SHUT_WR)
        if sys.platform != "linux":
            return
        deadline = time.monotonic() + PUBLIC_DRAIN_SECONDS
        interval = 0.001
        while pending_output(sock) > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(interval, remaining))
            interval = min(PUBLIC_DRAIN_POLL_SECONDS, interval * 2)
    except OSError:
        # A closed/disconnected peer or unsupported ioctl must not strand a slot.
        return


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = 16

    def __init__(self, address, store, settings=None, *, static=None, public_only=False, bandwidth=None, history_reader=None):
        require(address[0] == "127.0.0.1" and type(address[1]) is int and 0 <= address[1] <= 65535,
                "binding", "Only IPv4 loopback binding is supported.")
        require(type(public_only) is bool, "configuration", "Invalid public listener mode.")
        self.public_only = public_only
        from .admin_auth import Sessions
        self.admin_sessions = None if public_only else Sessions()
        require(not public_only or bandwidth is None, "configuration", "Private bandwidth control only.")
        require(not public_only or history_reader is None, "configuration", "Private activity history only.")
        self.history_reader = history_reader
        self.bandwidth = bandwidth
        self.store, self.settings = store, settings
        self.static = Path(static) if static else Path(__file__).resolve().parents[1] / "static"
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(3)
        return sock, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            if not self.public_only:
                super().process_request_thread(request, client_address)
            else:
                # Match socketserver's exception handling. Only workers perform
                # a bounded drain; overload rejection never waits in accept().
                try:
                    self.finish_request(request, client_address)
                except Exception:
                    self.handle_error(request, client_address)
                finally:
                    try:
                        drain_public_response(request)
                    finally:
                        self.close_request(request)
        finally:
            self.slots.release()

    def handle_error(self, *_):
        pass


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "ByNet"
    sys_version = ""

    def log_message(self, *_):
        pass

    def log_error(self, *_):
        pass

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(4097)
            if len(self.raw_requestline) > 4096:
                self.requestline, self.request_version, self.command = "", "HTTP/1.0", ""
                self.send_error(414)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            # BaseHTTPRequestHandler normalizes a leading //; the public listener
            # must reject it rather than silently accepting a different target.
            self.original_target = self.raw_requestline.decode("iso-8859-1").split()[1]
            self.close_connection = True
            self.dispatch()
        except (OSError, TimeoutError):
            self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": {"code": "invalid_request", "message": "Invalid HTTP request."}})

    def reply(self, status, value, *, content_type="application/json", attachment=False, location=None):
        body = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()
        self.send_response(status)
        for key, val in {"Content-Type": content_type, "Content-Length": str(len(body)),
                         "Cache-Control": "no-store", "Pragma": "no-cache", "Connection": "close",
                         "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                         "X-Frame-Options": "DENY", "Cross-Origin-Resource-Policy": "same-origin",
                         "Content-Security-Policy": "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}.items():
            self.send_header(key, val)
        if attachment:
            self.send_header("Content-Disposition", 'attachment; filename="bynet-profile.json"')
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def client_identity(self, token):
        store = self.server.store
        with store.lock:
            identity = store.authenticate(token)
            if getattr(self.server, "public_only", False):
                require(not store.get(identity)["revoked"], "unauthorized", "Authentication required.", 401)
            return identity

    def auth(self, admin=False):
        require(not (admin and getattr(self.server, "public_only", False)),
                "not_found", "Route not found.", 404)
        headers = self.headers.get_all("Authorization", [])
        require(len(headers) == 1 and headers[0].startswith("Bearer "), "unauthorized", "Authentication required.", 401)
        if admin:
            sessions = getattr(self.server, "admin_sessions", None)
            if sessions is not None and sessions.authorize(self.server.store, headers[0][7:]):
                return None
            return self.server.store.authenticate(headers[0][7:], admin=True)
        return self.client_identity(headers[0][7:])

    def body(self, limit=MAX_BODY):
        lengths = self.headers.get_all("Content-Length", [])
        require(len(lengths) == 1 and re.fullmatch(r"[0-9]{1,6}", lengths[0]) is not None)
        size = int(lengths[0])
        require(size <= limit, "too_large", "Request body is too large.", 413)
        require(self.headers.get_content_type() == "application/json", "content_type", "Use application/json.", 415)
        raw = self.rfile.read(size)
        require(len(raw) == size)
        return private.decode(raw)

    def static_file(self):
        mapping = {"/": ("index.html", "text/html; charset=utf-8"),
                   "/static/bynet.css": ("bynet.css", "text/css; charset=utf-8"),
                   "/static/bynet.js": ("bynet.js", "text/javascript; charset=utf-8")}
        mapping.update({"/app/" + name: ("client/" + name, mime) for name, mime in CLIENT_ASSETS})
        mapping["/app/"] = mapping["/app/index.html"]
        require(self.path in mapping, "not_found", "Asset not found.", 404)
        name, mime = mapping[self.path]
        path = self.server.static / name
        require(not self.server.static.is_symlink() and not path.parent.is_symlink() and not path.is_symlink() and path.is_file(), "not_found", "Asset not found.", 404)
        require(path.stat().st_size <= 1024 * 1024, "not_found", "Asset not found.", 404)
        self.reply(200, path.read_bytes(), content_type=mime)

    def dispatch(self):
        try:
            require(sum(len(k) + len(v) for k, v in self.headers.items()) <= MAX_BODY, "too_large", "Headers are too large.", 431)
            hosts = self.headers.get_all("Host", [])
            allowed = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
            require(len(hosts) == 1 and hosts[0] in allowed, "forbidden", "Request origin is not allowed.", 403)
            origins = self.headers.get_all("Origin", [])
            require(not origins or origins == ["http://" + hosts[0]], "forbidden", "Request origin is not allowed.", 403)
            require(self.headers.get("Sec-Fetch-Site") not in ("cross-site", "same-site"), "forbidden", "Request origin is not allowed.", 403)
            require(not self.headers.get_all("Transfer-Encoding") and not self.headers.get_all("Expect"))
            require(self.command in ("GET", "POST"), "method", "Method not allowed.", 405)
            require(self.path.startswith("/") and not self.path.startswith("//") and not any(c in self.path for c in "?#%\\"))
            if getattr(self.server, "public_only", False):
                # This independent gate runs before static lookup, authentication,
                # or a store operation, even if a reverse proxy is misconfigured.
                require(self.original_target == self.path)
                require(self.command == "GET", "method", "Method not allowed.", 405)
                require(self.path in PUBLIC_GET_PATHS or SUBSCRIPTION_PATH.fullmatch(self.path) is not None,
                        "not_found", "Route not found.", 404)
                fetch_sites = self.headers.get_all("Sec-Fetch-Site", [])
                require(not fetch_sites or fetch_sites in (["same-origin"], ["none"]),
                        "forbidden", "Request origin is not allowed.", 403)
            if self.command == "GET":
                require(not self.headers.get_all("Content-Length") or self.headers.get_all("Content-Length") == ["0"])
                if self.path == "/health":
                    return self.reply(200, {"status": "ok"})
                if self.path == "/app":
                    return self.reply(308, b"", content_type="text/plain", location="/app/")
                if self.path in ("/", "/static/bynet.css", "/static/bynet.js") or self.path.startswith("/app/"):
                    return self.static_file()
            store = self.server.store
            if self.path == "/v1/admin/login":
                require(self.command == "POST", "method", "Method not allowed.", 405)
                require(not self.headers.get_all("Authorization"))
                sessions = getattr(self.server, "admin_sessions", None)
                require(sessions is not None, "password_unavailable", "Administrator password unavailable.", 503)
                return self.reply(200, sessions.login(store, self.body(limit=2048)))
            if self.path.startswith("/v1/admin/"):
                self.auth(admin=True)
                if self.path == "/v1/admin/logout":
                    require(self.command == "POST", "method", "Method not allowed.", 405)
                    require(self.body(limit=128) == {})
                    sessions = getattr(self.server, "admin_sessions", None)
                    if sessions is not None:
                        sessions.logout(self.headers["Authorization"][7:])
                    return self.reply(200, {"signed_out": True})
                if self.path == "/v1/admin/bandwidth":
                    from .bandwidth import WIRE_LIMIT, policy
                    data = self.body(limit=WIRE_LIMIT) if self.command == "POST" else None
                    if data is not None:
                        policy(data)
                    bridge = getattr(self.server, "bandwidth", None)
                    require(bridge is not None, "bandwidth_unavailable", "Bandwidth control unavailable.", 503)
                    return self.reply(200, bridge.request(data))
                data = self.body() if self.command == "POST" else None
                if self.path == "/v1/admin/devices":
                    if self.command == "GET":
                        return self.reply(200, {"devices": store.listing()})
                    profile.require_endpoint_mode(self.server.settings, data)
                    device, token = store.create(data)
                    return self.reply(201, profile.envelope(device, token, self.server.settings))
                match = re.fullmatch(r"/v1/admin/devices/(" + ID + r")(?:/(profile|subscription|history|disable|enable|revoke|renew|rotate-token|endpoint-mode))?", self.path)
                require(match is not None, "not_found", "Route not found.", 404)
                identity, action = match.groups()
                if self.command == "GET":
                    if action is None:
                        return self.reply(200, store.status(identity))
                    if action == "profile":
                        return self.reply(200, profile.render(store, identity, self.server.settings), attachment=True)
                    if action == "subscription":
                        device, token = store.recover_subscription(identity)
                        return self.reply(200, profile.envelope(device, token, self.server.settings))
                    if action == "history":
                        # Check registration before accessing the separate history file.
                        with store.lock:
                            store.get(identity)
                        reader = getattr(self.server, "history_reader", None)
                        require(reader is not None, "history_unavailable", "Activity history is temporarily unavailable.", 503)
                        return self.reply(200, reader.read(identity))
                elif action and action not in ("profile", "subscription", "history"):
                    if action == "endpoint-mode":
                        profile.require_endpoint_mode(self.server.settings, data)
                    device, token = store.mutate(identity, action, data)
                    return self.reply(200, profile.envelope(device, token, self.server.settings) if token else device)
                raise Error("method", "Method not allowed.", 405)
            if self.command == "GET":
                if self.path in ("/v1/client/status", "/v1/client/profile"):
                    identity, action = self.auth(), self.path.rsplit("/", 1)[1]
                else:
                    match = SUBSCRIPTION_PATH.fullmatch(self.path)
                    require(match is not None, "not_found", "Route not found.", 404)
                    identity = self.client_identity(match[1])
                    action = match[2]
                if action == "status":
                    status = store.status(identity)
                    require(not (getattr(self.server, "public_only", False) and status["status"] == "revoked"),
                            "unauthorized", "Authentication required.", 401)
                    return self.reply(200, status)
                return self.reply(200, profile.render(store, identity, self.server.settings), attachment=True)
            raise Error("not_found", "Route not found.", 404)
        except Error as exc:
            self.reply(exc.status, {"error": {"code": exc.code, "message": exc.message}})
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception:
            self.reply(503, {"error": {"code": "unavailable", "message": "Service is temporarily unavailable."}})
