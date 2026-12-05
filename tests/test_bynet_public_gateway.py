"""Offline contracts and optional real-Caddy validation and loopback HTTPS tests."""
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import tempfile
import unittest
from unittest import mock

from backend.bynet import cli
from backend.bynet.http import CLIENT_ASSETS, PUBLIC_GET_PATHS
from scripts import bynet_public_gateway as gateway


ROOT = Path(__file__).resolve().parents[1]


def server(config):
    return config["apps"]["http"]["servers"]["bynet_public"]


def proxy_route(config):
    return next(route for route in server(config)["routes"]
                if any(handler["handler"] == "reverse_proxy" for handler in route["handle"]))


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.config = gateway.render_config()

    def test_only_customer_backend_is_reachable_and_no_filesystem_server_exists(self):
        handlers = [handler for route in server(self.config)["routes"] for handler in route["handle"]]
        proxies = [handler for handler in handlers if handler["handler"] == "reverse_proxy"]
        self.assertEqual(len(proxies), 1)
        self.assertEqual(proxies[0]["upstreams"], [{"dial": "127.0.0.1:8789"}])
        self.assertNotIn("rewrite", proxies[0])
        self.assertNotIn("file_server", [handler["handler"] for handler in handlers])
        self.assertNotIn("authentication", [handler["handler"] for handler in handlers])
        self.assertEqual(self.config["admin"], {"disabled": True, "config": {"persist": False}})
        self.assertEqual(server(self.config)["listen"], ["127.0.0.1:8443"])
        self.assertEqual(server(self.config)["routes"][-1]["handle"][0]["status_code"], 404)

    def test_raw_uri_allowlist_matches_backend_and_denies_ambiguous_paths(self):
        route = proxy_route(self.config)
        exact = route["match"][0]["vars"][gateway.RAW_URI]
        regexp = route["match"][1]["vars_regexp"][gateway.RAW_URI]["pattern"]
        self.assertEqual(set(exact) | {"/app"}, set(PUBLIC_GET_PATHS))
        self.assertEqual(set(gateway.PORTAL_ASSETS), {name for name, _ in CLIENT_ASSETS})
        self.assertIsInstance(gateway.PORTAL_ASSETS, tuple)
        self.assertIsInstance(PUBLIC_GET_PATHS, frozenset)
        # This checks the emitted contract, not Caddy's implementation. Real
        # parsing is separately optional, and wire behavior needs release testing.
        for path in exact + ["/s/" + "A" * 43 + "/status", "/s/" + "_" * 43 + "/profile.json"]:
            self.assertTrue(path in exact or re.fullmatch(regexp, path))
        for path in ("/", "/health", "/static/bynet.js", "/v1/admin/devices", "/app/admin.token",
                     "/app/../", "/app/./index.html", "/app//index.html", "//app/", "/APP/",
                     "/%61pp/", "/app/%2e%2e/", "/app/%252e%252e/", "/app/?", "/app/#x",
                     "/app/\\index.html", "https://vpn.example.com/app/",
                     "/s/" + "A" * 43 + "/profileXjson", "/s/" + "A" * 44 + "/status",
                     "/s/" + "A" * 43 + "/status?x", "/s/{env.SYNTHETIC}/status"):
            self.assertFalse(path in exact or re.fullmatch(regexp, path))
        self.assertNotIn('"path"', json.dumps(route))
        self.assertNotIn('"path_regexp"', json.dumps(route))

    def test_exact_host_origin_and_method_gates_precede_any_proxy_or_redirect(self):
        routes = server(self.config)["routes"]
        self.assertEqual(routes[1]["match"], [{"not": [
            {"vars": {"{http.request.hostport}": ["vpn.example.com:8443"]}},
        ]}])
        self.assertEqual(routes[2]["match"], [{"not": [{"method": ["GET"]}]}])
        self.assertEqual(routes[3]["match"], [{"not": [
            {"header": {"Origin": None}},
            {"vars": {"{http.request.header.Origin}": ["https://vpn.example.com:8443"]}},
        ]}])
        self.assertEqual(routes[5]["match"], [{"not": [
            {"header": {"Sec-Fetch-Site": None}},
            {"vars": {"{http.request.header.Sec-Fetch-Site}": ["same-origin", "none"]}},
        ]}])
        self.assertEqual(routes[7]["match"], [{"vars": {gateway.RAW_URI: ["/", "/app"]}}])
        redirect = routes[7]["handle"][0]
        self.assertEqual((redirect["status_code"], redirect["headers"]["Location"]), (308, ["/app/"]))
        self.assertTrue(all(route["terminal"] for i, route in enumerate(routes[1:], 1) if i != 4))
        self.assertEqual(routes[8], proxy_route(self.config))

    def test_validated_public_origin_is_replaced_with_backend_loopback_origin(self):
        proxy = proxy_route(self.config)["handle"][0]
        self.assertEqual(proxy["headers"]["request"]["set"], {
            "Host": ["127.0.0.1:8789"], "Origin": ["http://127.0.0.1:8789"],
        })
        self.assertNotIn("Authorization", proxy["headers"]["request"].get("delete", []))
        self.assertIn("X-Forwarded-For", proxy["headers"]["request"]["delete"])
        self.assertNotIn("trusted_proxies", proxy)

    def test_navigation_exception_requires_all_singleton_matchers(self):
        route = server(self.config)["routes"][4]
        # Caddy ORs vars entries: each requirement must have its own matcher.
        # The outer not rejects any failed requirement, giving conjunction.
        self.assertEqual(route["match"], [{
            "not": [
                {"not": [{"vars": {gateway.RAW_URI: ["/", "/app", "/app/", "/app/index.html"]}}]},
                {"not": [{"vars": {"{http.request.header.Sec-Fetch-Site}": ["cross-site", "same-site"]}}]},
                {"not": [{"vars": {"{http.request.header.Sec-Fetch-Mode}": ["navigate"]}}]},
                {"not": [{"vars": {"{http.request.header.Sec-Fetch-Dest}": ["document"]}}]},
            ],
            "header": {"Origin": None, "Authorization": None},
        }])
        self.assertEqual(route["handle"], [{"handler": "headers", "request": {
            "delete": ["Sec-Fetch-Site"],
        }}])
        self.assertNotIn("terminal", route)

    def test_all_application_responses_are_no_store_without_request_logging(self):
        config = self.config
        self.assertEqual(config["logging"], {
            "logs": {"default": {"writer": {"output": "discard"}}},
            "sink": {"writer": {"output": "discard"}},
        })
        current = server(config)
        self.assertNotIn("logs", current)
        security = current["routes"][0]["handle"][0]["response"]
        self.assertEqual(security["set"]["Cache-Control"], ["no-store"])
        self.assertEqual(security["set"]["Referrer-Policy"], ["no-referrer"])
        self.assertTrue(security["deferred"])
        error = current["errors"]["routes"][0]["handle"][0]
        self.assertEqual(error["status_code"], "{http.error.status_code}")
        self.assertEqual(error["headers"]["Cache-Control"], ["no-store"])
        self.assertNotIn("{", error["body"])

    def test_tls_staging_disables_trust_install_and_uses_standard_defaults(self):
        apps = self.config["apps"]
        self.assertEqual(apps["pki"]["certificate_authorities"]["local"]["install_trust"], False)
        self.assertEqual(apps["tls"]["certificates"], {"automate": ["vpn.example.com"]})
        self.assertEqual(apps["tls"]["automation"]["policies"][0]["issuers"], [{"module": "internal"}])
        self.assertTrue(server(self.config)["strict_sni_host"])
        self.assertEqual(server(self.config)["automatic_https"], {"disable_redirects": True})
        self.assertEqual(server(self.config)["protocols"], ["h1", "h2"])
        self.assertEqual(server(self.config)["tls_connection_policies"], [
            {"match": {"sni": ["vpn.example.com"]}},
        ])

    def test_external_port_443_is_independent_of_unprivileged_listen_port(self):
        config = gateway.render_config(public_port=443, listen_ipv4="192.168.10.2")
        current = server(config)
        self.assertEqual(current["listen"], ["192.168.10.2:8443"])
        self.assertEqual(current["routes"][1]["match"][0]["not"][0]["vars"],
                         {"{http.request.hostport}": ["vpn.example.com"]})
        self.assertEqual(current["routes"][3]["match"][0]["not"][1]["vars"],
                         {"{http.request.header.Origin}": ["https://vpn.example.com"]})

    def test_certificate_paths_are_rendered_without_reading_files_or_installing(self):
        with mock.patch("builtins.open", side_effect=AssertionError("unexpected file access")), \
                mock.patch.object(subprocess, "run", side_effect=AssertionError("unexpected execution")):
            config = gateway.render_config(certificate_file="/var/lib/bynet-public/tls/server.crt",
                                           key_file="/var/lib/bynet-public/tls/server.key")
        self.assertNotIn("pki", config["apps"])
        self.assertEqual(server(config)["automatic_https"], {"disable": True})
        self.assertEqual(config["apps"]["tls"]["certificates"], {"load_files": [{
            "certificate": "/var/lib/bynet-public/tls/server.crt",
            "key": "/var/lib/bynet-public/tls/server.key",
        }]})

    def test_invalid_inputs_fail_without_echoing_input(self):
        invalid = (
            {"public_host": "vpn.example.com\ninjected"}, {"public_host": "*.example.com"},
            {"public_host": "vpn.example.com:8443"}, {"public_host": "VPN.example.com"},
            {"public_host": "127.0.0.1"}, {"public_host": "vpn..example.com"},
            {"public_host": "vpn.example.com."}, {"public_host": "{env.SYNTHETIC}"},
            {"listen_ipv4": "0.0.0.0"}, {"listen_ipv4": "::1"}, {"listen_ipv4": "192.168.0.0"},
            {"listen_ipv4": "192.168.255.255"}, {"listen_ipv4": "192.0.2.1"},
            {"public_port": 80}, {"public_port": True}, {"listen_port": 8788}, {"listen_port": 8789},
            {"listen_port": 18444}, {"listen_port": "8443"}, {"listen_port": 65536},
            {"storage_root": "/tmp/../other"}, {"storage_root": "/tmp/.local/storage"},
            {"storage_root": "/tmp/{env.SYNTHETIC}"}, {"storage_root": "relative"},
            {"certificate_file": "/tmp/cert"}, {"key_file": "/tmp/key"},
            {"certificate_file": "/tmp/same", "key_file": "/tmp/same"},
        )
        for params in invalid:
            with self.assertRaises(gateway.GatewayError) as caught:
                gateway.render_config(**params)
            self.assertNotIn("injected", str(caught.exception))
            self.assertNotIn("{env.", str(caught.exception))
        changed = gateway.render_config()
        changed["apps"]["http"]["servers"]["bynet_public"]["routes"].clear()
        self.assertEqual(gateway.render_config(), self.config)

    def test_renderer_cli_only_writes_validated_json_to_stdout(self):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = gateway.main(["--public-port", "443"])
        self.assertEqual((code, error.getvalue()), (0, ""))
        self.assertEqual(json.loads(output.getvalue()), gateway.render_config(public_port=443))


class PublicCLITests(unittest.TestCase):
    def test_public_dry_run_does_not_open_state_start_workers_or_bind(self):
        output, error = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "Store") as store, mock.patch.object(cli, "Server") as bound, \
                mock.patch.object(cli, "Controller") as controller, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = cli.main(["--state", "/synthetic/state", "--dry-run", "serve-public"])
        self.assertEqual((code, error.getvalue()), (0, ""))
        self.assertEqual(json.loads(output.getvalue())["action"], "serve-public")
        store.assert_not_called()
        bound.assert_not_called()
        controller.assert_not_called()

    def test_public_entrypoint_passes_independent_mode_without_a_runtime_worker(self):
        output, error = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "Store") as store, mock.patch.object(cli, "Server") as bound, \
                mock.patch.object(cli, "Controller") as controller, mock.patch.object(cli.signal, "signal"), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            bound.return_value.serve_forever.side_effect = KeyboardInterrupt
            code = cli.main(["--state", "/synthetic/state", "serve-public"])
        self.assertEqual(code, 0)
        bound.assert_called_once_with(("127.0.0.1", 8789), store.return_value, None, public_only=True, bandwidth=None)
        controller.assert_not_called()
        bound.return_value.server_close.assert_called_once()
        self.assertNotIn("/synthetic/state", output.getvalue() + error.getvalue())

    def test_public_cli_has_no_runtime_opt_in_and_private_default_is_preserved(self):
        output = io.StringIO()
        with contextlib.redirect_stderr(output), self.assertRaises(SystemExit):
            cli.parser().parse_args(["--state", "/synthetic/state", "serve-public", "--runtime"])
        self.assertEqual(output.getvalue(), "Invalid command arguments. Use --help.\n")
        self.assertEqual(cli.parser().parse_args(["--state", "/synthetic/state", "serve"]).port, 8787)


class RealCaddyValidationTests(unittest.TestCase):
    def test_optional_installed_caddy_validates_with_isolated_storage_and_no_trust_install(self):
        binary = os.environ.get("BYNET_CADDY_BINARY") or shutil.which("caddy")
        if binary is None:
            self.skipTest("Caddy is not installed; no download or installation is attempted")
        version = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=10)
        match = re.match(r"v?(\d+)\.(\d+)\.(\d+)\b", version.stdout)
        self.assertIsNotNone(match, "Could not verify the installed Caddy release")
        self.assertGreaterEqual(tuple(map(int, match.groups())), gateway.REVIEWED_CADDY_VERSION,
                                "Caddy is older than the reviewed security baseline")
        # No global Caddy directories, trust stores, listeners or network issuance.
        with tempfile.TemporaryDirectory(prefix="bynet-caddy-validation-", dir=ROOT) as temp:
            root = Path(temp)
            config = gateway.render_config(storage_root=str(root / "storage"))
            path = root / "caddy.json"
            path.write_text(json.dumps(config))
            env = dict(os.environ, XDG_DATA_HOME=str(root / "data"), XDG_CONFIG_HOME=str(root / "config"))
            result = subprocess.run([binary, "validate", "--config", str(path)],
                                    env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, "Caddy rejected the generated configuration")


class RealCaddyHTTPSBoundaryTests(unittest.TestCase):
    """Actual Caddy TLS plus the customer backend, using only synthetic fixtures."""
    @classmethod
    def setUpClass(cls):
        from backend.bynet import private
        from backend.bynet.http import Server
        from backend.bynet.state import Store
        from test_bynet_state import REQUEST

        binary = os.environ.get("BYNET_CADDY_BINARY") or shutil.which("caddy")
        if binary is None:
            raise unittest.SkipTest("Caddy unavailable; no download or installation is attempted")
        version = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=10)
        match = re.match(r"v?(\d+)\.(\d+)\.(\d+)\b", version.stdout)
        if match is None or tuple(map(int, match.groups())) < gateway.REVIEWED_CADDY_VERSION:
            raise AssertionError("Caddy is older than the reviewed security baseline")
        cls.temp = tempfile.TemporaryDirectory(prefix="bynet-caddy-https-", dir=ROOT)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.store = Store.initialize(cls.root / "state")
        cls.addClassCleanup(cls.store.close)
        cls.admin = private.read(cls.root / "state" / "admin.token").strip()
        cls.device, cls.token = cls.store.create(REQUEST)
        assets = cls.root / "assets"
        (assets / "client").mkdir(parents=True)
        for name in gateway.PORTAL_ASSETS:
            (assets / "client" / name).write_text("synthetic customer asset")
        (assets / "index.html").write_text("synthetic private administration")
        cls.backend = Server(("127.0.0.1", 0), cls.store, static=assets, public_only=True)
        cls.thread = threading.Thread(target=cls.backend.serve_forever,
                                      kwargs={"poll_interval": .02}, daemon=True)
        cls.thread.start()

        def stop_backend():
            cls.backend.shutdown()
            cls.backend.server_close()
            cls.thread.join(timeout=3)
        cls.addClassCleanup(stop_backend)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            cls.port = reservation.getsockname()[1]
        cls.authority = "vpn.example.com:" + str(cls.port)
        cls.origin = "https://" + cls.authority
        config = gateway.render_config(public_port=cls.port, listen_port=cls.port,
                                       storage_root=str(cls.root / "storage"))
        # Only the test harness uses an ephemeral backend; the delivered renderer
        # always targets the dedicated 8789 customer listener.
        upstream = "127.0.0.1:" + str(cls.backend.server_port)
        proxy = proxy_route(config)["handle"][0]
        proxy["upstreams"] = [{"dial": upstream}]
        proxy["headers"]["request"]["set"] = {"Host": [upstream], "Origin": ["http://" + upstream]}
        config_path = cls.root / "caddy.json"
        config_path.write_text(json.dumps(config))
        env = dict(os.environ, XDG_DATA_HOME=str(cls.root / "data"),
                   XDG_CONFIG_HOME=str(cls.root / "config"))
        validated = subprocess.run([binary, "validate", "--config", str(config_path)],
                                   env=env, capture_output=True, timeout=30)
        if validated.returncode:
            raise AssertionError("Caddy rejected the isolated HTTPS configuration")
        ca = cls.root / "storage" / "pki" / "authorities" / "local" / "root.crt"
        cls.context = ssl.create_default_context(cafile=str(ca))
        cls.log_path = cls.root / "synthetic-caddy-output.log"
        cls.log = cls.log_path.open("wb")
        cls.addClassCleanup(cls.log.close)
        cls.process = subprocess.Popen([binary, "run", "--config", str(config_path)],
                                       env=env, stdout=cls.log, stderr=cls.log)

        def stop_caddy():
            cls.process.terminate()
            try:
                cls.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.process.kill()
                cls.process.wait(timeout=5)
        cls.addClassCleanup(stop_caddy)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if cls.process.poll() is not None:
                raise AssertionError("Isolated Caddy exited before readiness")
            try:
                code, _, _ = cls.send("/")
                if code == 308:
                    return
            except (OSError, ssl.SSLError, http.client.HTTPException):
                pass
            time.sleep(.05)
        raise AssertionError("Isolated Caddy did not become ready")

    @classmethod
    def send(cls, target, *, method="GET", token=None, headers=(), host=None, body=b""):
        fields = [("Host", cls.authority if host is None else host), ("Connection", "close")]
        if token:
            fields.append(("Authorization", "Bearer " + token))
        fields.extend(headers)
        raw = (method + " " + target + " HTTP/1.1\r\n" +
               "".join(key + ": " + value + "\r\n" for key, value in fields) + "\r\n").encode() + body
        with socket.create_connection(("127.0.0.1", cls.port), timeout=3) as plain:
            with cls.context.wrap_socket(plain, server_hostname="vpn.example.com") as secured:
                secured.sendall(raw)
                response = http.client.HTTPResponse(secured, method=method)
                response.begin()
                return response.status, dict(response.getheaders()), response.read()

    def test_https_root_redirect_portal_and_device_authentication(self):
        code, headers, body = self.send("/")
        self.assertEqual((code, headers["Location"], body), (308, "/app/", b""))
        self.assertNotIn("alt-svc", {key.lower() for key in headers})
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(self.send("/app/")[2], b"synthetic customer asset")
        for path in ("/v1/client/status", "/v1/client/profile"):
            self.assertEqual(self.send(path)[0], 401)
            self.assertEqual(self.send(path, token=self.admin)[0], 401)
        code, headers, body = self.send("/v1/client/status", token=self.token,
                                        headers=[("Origin", self.origin)])
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["id"], self.device["id"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual(self.send("/s/" + self.token + "/status")[0], 200)
        self.assertEqual(self.send("/s/" + self.token + "/profile.json")[0], 503)

    def test_private_admin_unknown_paths_and_all_mutations_are_blocked(self):
        for path in ("/v1/admin/devices", "/v1/admin/devices/" + "0" * 32 + "/profile",
                     "/static/bynet.js", "/static/bynet.css", "/health", "/app/admin.token", "/unknown"):
            code, headers, body = self.send(path, token=self.admin)
            self.assertEqual(code, 404)
            self.assertNotIn(b"synthetic private administration", body)
            self.assertEqual(headers["Cache-Control"], "no-store")
        for method in ("POST", "PUT", "DELETE", "HEAD", "OPTIONS"):
            self.assertEqual(self.send("/v1/client/status", method=method, token=self.admin)[0], 405)

    def test_original_target_denies_percent_slash_traversal_query_and_absolute_aliases(self):
        for path in ("//app/", "/app//index.html", "/app/./index.html", "/app/../v1/admin/devices",
                     "/%61pp/", "/app/%2e%2e/v1/admin/devices", "/app/%252e%252e/",
                     "/app/?", "/app/?token=synthetic", "/app/#fragment", "/APP/",
                     "/app/\\index.html", "https://" + self.authority + "/app/",
                     "/s/" + self.token + "/profileXjson", "/s/" + self.token + "/status/extra",
                     "/s/{env.SYNTHETIC_PROBE}/status"):
            self.assertIn(self.send(path, token=self.admin)[0], (400, 404))

    def test_origin_fetch_context_and_host_are_checked_before_rewriting(self):
        self.assertEqual(self.send("/app/", host="other.example.com")[0], 421)
        self.assertEqual(self.send("/app/", host="vpn.example.com:1")[0], 421)
        cases = (
            [("Origin", "https://other.example.com")], [("Origin", "null")], [("Origin", "")],
            [("Origin", self.origin), ("Origin", "https://other.example.com")],
            [("Origin", self.origin), ("Origin", self.origin)],
            [("Sec-Fetch-Site", "cross-site")], [("Sec-Fetch-Site", "same-site")],
            [("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "none")],
        )
        for headers in cases:
            self.assertEqual(self.send("/v1/client/status", token=self.token, headers=headers)[0], 403)
        self.assertEqual(self.send("/app/", headers=[("Sec-Fetch-Site", "none")])[0], 200)

    def test_cross_site_top_level_public_navigation_only(self):
        for site in ("cross-site", "same-site"):
            headers = [("Sec-Fetch-Site", site), ("Sec-Fetch-Mode", "navigate"),
                       ("Sec-Fetch-Dest", "document")]
            for path, expected in (("/", 308), ("/app", 308), ("/app/", 200),
                                   ("/app/index.html", 200)):
                code, response_headers, body = self.send(path, headers=headers)
                self.assertEqual(code, expected)
                self.assertEqual(response_headers["Cache-Control"], "no-store")
                if expected == 308:
                    self.assertEqual(response_headers["Location"], "/app/")
                    self.assertEqual(body, b"")
                else:
                    self.assertEqual(body, b"synthetic customer asset")
            # A 401/404/503 from the backend is not sufficient: denied navigation
            # must stop at the gateway, before making any upstream connection.
            denied_paths = ("/v1/client/status", "/v1/client/profile",
                            "/s/" + self.token + "/status",
                            "/s/" + self.token + "/profile.json",
                            "/v1/admin/devices", "/static/bynet.js", "/health", "/unknown",
                            "/app/?", "/app/?x=1", "/app/index.html?x=1", "/app?x=1", "/?x=1",
                            "//app/", "/app//index.html", "/app/./index.html", "/APP/",
                            "/%61pp/", "/app/%69ndex.html", "/app/../app/index.html",
                            "/app/\\index.html", "https://" + self.authority + "/app/")
            denied_paths += tuple("/app/" + name for name in gateway.PORTAL_ASSETS if name != "index.html")
            with mock.patch.object(self.backend, "process_request", wraps=self.backend.process_request) as contacted:
                for path in denied_paths:
                    code, response_headers, _ = self.send(path, headers=headers)
                    self.assertEqual(code, 403)
                    self.assertEqual(response_headers["Cache-Control"], "no-store")
                contacted.assert_not_called()

    def test_navigation_rejects_missing_invalid_and_duplicate_context_or_credentials(self):
        for site in ("cross-site", "same-site"):
            headers = [("Sec-Fetch-Site", site), ("Sec-Fetch-Mode", "navigate"),
                       ("Sec-Fetch-Dest", "document")]
            denied_headers = []
            for index, (_, value) in enumerate(headers):
                # Missing Site is still allowed by the general policy, so only
                # test missing Mode/Dest here; invalid Site must remain denied.
                if index:
                    denied_headers.append(headers[:index] + headers[index + 1:])
                for replacement in ("", "invalid", value.upper(), value + "," + value):
                    denied_headers.append(headers[:index] + [(headers[index][0], replacement)] + headers[index + 1:])
                for duplicate in (value, "none", ""):
                    denied_headers.append(headers + [(headers[index][0], duplicate)])
            for name in ("Origin", "Authorization"):
                for value in ("", "null", self.origin if name == "Origin" else "Bearer " + self.token):
                    denied_headers.append(headers + [(name, value)])
                    denied_headers.append(headers + [(name, value), (name, value)])
            for mode, dest in (("cors", "document"), ("no-cors", "document"),
                               ("navigate", "iframe"), ("navigate", "empty")):
                denied_headers.append([("Sec-Fetch-Site", site),
                                       ("Sec-Fetch-Mode", mode), ("Sec-Fetch-Dest", dest)])
            with mock.patch.object(self.backend, "process_request", wraps=self.backend.process_request) as contacted:
                for path in ("/", "/app", "/app/", "/app/index.html"):
                    for fields in denied_headers:
                        self.assertEqual(self.send(path, headers=fields)[0], 403)
                contacted.assert_not_called()

    def test_navigation_keeps_host_method_and_body_gates(self):
        for site in ("cross-site", "same-site"):
            headers = [("Sec-Fetch-Site", site), ("Sec-Fetch-Mode", "navigate"),
                       ("Sec-Fetch-Dest", "document")]
            with mock.patch.object(self.backend, "process_request", wraps=self.backend.process_request) as contacted:
                for path in ("/", "/app", "/app/", "/app/index.html"):
                    for host in ("other.example.com", "vpn.example.com:1"):
                        self.assertEqual(self.send(path, headers=headers, host=host)[0], 421)
                    for method in ("POST", "PUT", "DELETE", "HEAD", "OPTIONS"):
                        self.assertEqual(self.send(path, headers=headers, method=method)[0], 405)
                    for extra, body in (([("Content-Length", "1")], b"x"),
                                        ([("Transfer-Encoding", "chunked")], b"0\r\n\r\n"),
                                        ([("Expect", "100-continue")], b"")):
                        self.assertEqual(self.send(path, headers=headers + extra, body=body)[0], 400)
                contacted.assert_not_called()

    def test_chunked_get_is_denied_before_the_backend_is_contacted(self):
        # Caddy 2.11.9's header matcher also checks Go's parsed TransferEncoding;
        # it must not depend on the raw header surviving net/http parsing.
        with mock.patch.object(self.backend, "process_request", wraps=self.backend.process_request) as contacted:
            for body in (b"0\r\n\r\n", b"1\r\nx\r\n0\r\n\r\n"):
                code, headers, _ = self.send("/v1/client/status", token=self.token,
                                             headers=[("Transfer-Encoding", "chunked")], body=body)
                self.assertEqual(code, 400)
                self.assertEqual(headers["Cache-Control"], "no-store")
            contacted.assert_not_called()

    def test_caddy_transport_failure_has_fixed_no_store_body_and_no_token_output(self):
        marker = "/s/" + self.token + "/status"

        def close_without_response(connection, _address):
            self.backend.shutdown_request(connection)

        # A real TCP upstream that closes without HTTP produces a Caddy transport
        # error, unlike an application-generated 503. No configuration is changed.
        with mock.patch.object(self.backend, "process_request", side_effect=close_without_response):
            code, headers, body = self.send(marker)
        self.assertEqual(code, 502)
        self.assertEqual(body, b"Request unavailable.\n")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.log.flush()
        logged = self.log_path.read_bytes()
        for value in (self.token, self.admin, marker):
            self.assertFalse(value.encode() in logged, "Transport failure logged a request credential")

    def test_token_bearing_paths_and_backend_failures_are_not_logged(self):
        marker = "/s/" + self.token + "/status"
        self.assertEqual(self.send(marker)[0], 200)
        with mock.patch.object(self.store, "status", side_effect=RuntimeError("synthetic-secret-error")):
            code, headers, body = self.send(marker)
        self.assertEqual(code, 503)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn(b"synthetic-secret-error", body)
        self.log.flush()
        logged = self.log_path.read_bytes()
        for value in (self.token, self.admin, marker, "synthetic-secret-error"):
            self.assertFalse(value.encode() in logged, "Sensitive request material reached Caddy output")


if __name__ == "__main__":
    unittest.main()
