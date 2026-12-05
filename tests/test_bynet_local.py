"""Launcher acceptance with disposable state and isolated loopback fixtures."""
from contextlib import closing, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from scripts import bynet_local as launcher


class FixtureWeb(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        code = 200
        if self.path == "/health":
            mime, data = "application/json", b'{"status":"ok"}'
        elif self.path in ("/", "/app/"):
            script = "/static/bynet.js" if self.path == "/" else "/app/portal.js"
            mime, data = "text/html", f'<script src="{script}"></script>'.encode()
        elif self.path in ("/v1/admin/devices", "/v1/client/status"):
            code, mime, data = 401, "application/json", b'{"error":{"code":"unauthorized"}}'
        elif self.path in launcher.ASSETS:
            mime, data = launcher.ASSETS[self.path][0], b"fixture"
        else:
            code, mime, data = 404, "application/json", b"{}"
        if self.path == self.server.missing:
            code, mime, data = 404, "application/json", b"{}"
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class LocalLauncher(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bynet-launcher-test-")
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "nested" / "web-state"

    def test_repeat_initialization_preserves_administrator_and_registered_device(self):
        console = io.StringIO()
        with redirect_stdout(console), redirect_stderr(console):
            with closing(launcher.open_state(self.path)) as store:
                admin = (self.path / "admin.token").read_text().strip()
                registration, device_key = store.create({"owner_label":"Synthetic household", "label":"Fixture",
                                                         "platform":"android", "core_version":"1.12.0"})
            inode = (self.path / "admin.token").stat().st_ino
            with closing(launcher.open_state(self.path)) as reopened:
                self.assertIsNone(reopened.authenticate(admin, admin=True))
                self.assertTrue(reopened.authenticate(device_key) == registration["id"])
                self.assertEqual(len(reopened.listing()), 1)
        self.assertEqual((self.path / "admin.token").stat().st_ino, inode)
        self.assertEqual((self.path / "admin.token").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o700)
        self.assertTrue(all(s not in console.getvalue() for s in (admin, device_key, registration["id"])),
                        "Private identifiers or keys reached launcher output")

    def test_partial_state_is_preserved(self):
        self.path.mkdir(mode=0o700, parents=True)
        token = self.path / "admin.token"
        token.write_text("synthetic-existing-content")
        token.chmod(0o600)
        with self.assertRaises(launcher.LaunchError):
            launcher.open_state(self.path)
        self.assertTrue(token.read_text() == "synthetic-existing-content")
        self.assertFalse((self.path / "state.sqlite3").exists())

    def test_occupied_port_keeps_existing_listener_and_state_untouched(self):
        with socket.socket() as existing:
            try:
                existing.bind((launcher.HOST, 0))
            except PermissionError:
                self.skipTest("Loopback sockets unavailable")
            existing.listen()
            existing.settimeout(2)
            port = existing.getsockname()[1]
            console = io.StringIO()
            with redirect_stdout(console), redirect_stderr(console):
                code = launcher.main(["--port", str(port), "--state", str(self.path)])
            self.assertEqual(code, 2)
            self.assertIn("already in use", console.getvalue())
            self.assertNotIn("http://", console.getvalue())
            self.assertFalse(self.path.exists())
            with socket.create_connection((launcher.HOST, port), timeout=2) as client:
                client.sendall(b"alive")
                conn, _ = existing.accept()
                with conn:
                    self.assertEqual(conn.recv(5), b"alive")

    def test_status_advertises_only_a_complete_local_web_application(self):
        try:
            server = ThreadingHTTPServer((launcher.HOST, 0), FixtureWeb)
        except PermissionError:
            self.skipTest("Loopback sockets unavailable")
        with server:
            server.missing = None
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02})
            thread.start()
            try:
                for missing in (None, "/app/", "/app/manifest.webmanifest", "/app/sw.js"):
                    with self.subTest(missing=missing):
                        server.missing = missing
                        stdout, stderr = io.StringIO(), io.StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            code = launcher.main(["status", "--port", str(server.server_port), "--state", str(self.path)])
                        if missing:
                            self.assertEqual(code, 2)
                            self.assertIn(missing, stderr.getvalue())
                            self.assertNotIn("http://", stdout.getvalue())
                        else:
                            self.assertEqual(code, 0)
                            self.assertIn(f"http://127.0.0.1:{server.server_port}/app/", stdout.getvalue())
                            self.assertIn("Administrator dashboard", stdout.getvalue())
                        self.assertFalse(self.path.exists(), "Status must leave private state untouched")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
