"""Loopback HTTP integration, with synthetic in-memory runtime evidence only."""
import contextlib
import http.client
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock

from backend.bynet import private, profile
from backend.bynet.errors import Error
from backend.bynet.http import Handler, Server
from backend.bynet.state import Store
from test_bynet_state import REQUEST
from types import SimpleNamespace


class MemorySocket:
    def __init__(self, raw):
        self.input, self.output = io.BytesIO(raw), bytearray()

    def makefile(self, mode, buffering=None):
        return self.input

    def sendall(self, value):
        self.output.extend(value)


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-http-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store.initialize(self.root)
        self.addCleanup(self.store.close)
        self.admin = private.read(self.root / "admin.token").strip()
        self.server = SimpleNamespace(store=self.store, settings=None, static=self.root / "assets", server_port=8787)

    def raw_request(self, raw):
        connection = MemorySocket(raw)
        Handler(connection, ("127.0.0.1", 1), self.server)
        return bytes(connection.output)

    def request(self, method="GET", path="/v1/admin/devices", token=None, data=None, headers=None):
        fields = {"Host": "127.0.0.1:" + str(self.server.server_port)}
        fields.update(headers or {})
        if token:
            fields["Authorization"] = "Bearer " + token
        body = json.dumps(data).encode() if data is not None else b""
        if data is not None:
            fields.setdefault("Content-Type", "application/json")
            fields["Content-Length"] = str(len(body))
        request = (method + " " + path + " HTTP/1.1\r\n" + "".join(k + ": " + v + "\r\n" for k, v in fields.items()) + "\r\n").encode() + body
        response = http.client.HTTPResponse(MemorySocket(self.raw_request(request)), method=method)
        response.begin()
        return response.status, dict(response.getheaders()), response.read()

    def create(self):
        status, _, raw = self.request("POST", token=self.admin, data=REQUEST)
        self.assertEqual(status, 201)
        return json.loads(raw)

    def test_bandwidth_private_auth_origin_schema_and_unavailable(self):
        path = "/v1/admin/bandwidth"
        bridge = mock.Mock()
        bridge.request.return_value = {"mode":"unlimited","mbps":None,"remaining_seconds":None}
        self.server.bandwidth = bridge
        self.assertEqual(self.request(path=path)[0], 401)
        client = self.create()["client_token"]
        self.assertEqual(self.request(path=path, token=client)[0], 401)
        for headers in ({"Origin":"https://example.invalid"}, {"Host":"example.invalid"},
                        {"Sec-Fetch-Site":"cross-site"}):
            self.assertEqual(self.request(path=path, token=self.admin, headers=headers)[0], 403)
        bridge.request.assert_not_called()
        self.assertEqual(self.request(path=path, token=self.admin)[0], 200)
        bridge.request.assert_called_once_with(None)
        bridge.reset_mock()
        valid = {"mode":"capped","mbps":10,"minutes":15}
        self.assertEqual(self.request("POST", path, self.admin, valid)[0], 200)
        bridge.request.assert_called_once_with(valid)
        bridge.reset_mock()
        for data in ({"mode":"unlimited","extra":1}, {"mode":"capped","mbps":True,"minutes":1}):
            self.assertEqual(self.request("POST", path, self.admin, data)[0], 400)
        self.assertEqual(self.request("POST", path, self.admin, {"padding":"x"*513})[0], 413)
        bridge.request.assert_not_called()
        self.server.public_only = True
        self.assertEqual(self.request(path=path, token=self.admin)[0], 404)
        self.assertEqual(self.request("POST", path, self.admin, valid)[0], 405)
        bridge.request.assert_not_called()
        self.server.public_only = False
        self.server.bandwidth = None
        self.assertEqual(self.request(path=path, token=self.admin)[0], 503)
        self.server.bandwidth = bridge
        bridge.request.side_effect = Error("bandwidth_unavailable", "Unavailable.", 503)
        self.assertEqual(self.request("POST", path, self.admin, valid)[0], 503)
        bridge.request.assert_called_once_with(valid)  # No retry of uncertain writes.

    def test_private_history_auth_scope_and_no_raw_data(self):
        from backend.bynet.activity import Reader
        from scripts import bynet_activity_history as observer
        first, second = self.create(), self.create()
        identity = first["device"]["id"]
        other = second["device"]["id"]
        target = self.root / "history" / "history.sqlite3"
        target.parent.mkdir(mode=0o700)
        self.server.history_reader = Reader(target, state_root=self.root)
        path = "/v1/admin/devices/" + identity + "/history"
        self.assertEqual(self.request(path=path, token=self.admin)[0], 503)
        self.assertEqual(self.request(path=path)[0], 401)
        self.assertEqual(self.request(path=path, token=first["client_token"])[0], 401)
        self.assertEqual(self.request("POST", path, self.admin, {})[0], 405)
        self.assertEqual(self.request(path="/v1/admin/devices/"+"0"*32+"/history", token=self.admin)[0], 404)
        clock = self.store.now()
        source = self.root / "state.sqlite3"
        self.assertEqual(observer.sample(source, target, observer.ObservationClock(clock, 1000, "test-boot")), "recorded")
        for device, up, down in ((identity, 7, 11), (other, 20, 40)):
            epoch, _ = self.store.begin_epoch(device)
            self.store.account(device, epoch, up, down)
        self.assertEqual(observer.sample(source, target, observer.ObservationClock(clock+60, 1060, "test-boot")), "recorded")
        before = target.read_bytes()
        code, headers, raw = self.request(path=path, token=self.admin)
        self.assertEqual(code, 200)
        result = json.loads(raw)
        self.assertEqual(result["state"], "sampled")
        self.assertTrue(result["source_available"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(result["intervals"][0]["upload_bytes"], 7)
        self.assertEqual(result["intervals"][0]["download_bytes"], 11)
        self.assertEqual(result["intervals"][0]["evidence"], "activity_observed")
        self.assertEqual(set(result["intervals"][0]), {"start_unix","end_unix","upload_bytes","download_bytes","evidence","reasons"})
        self.assertEqual(target.read_bytes(), before)
        for excluded in (identity, other, first["client_token"], self.admin, "start_observation", "last_lifetime_epoch_sums"):
            self.assertNotIn(excluded, raw.decode())
        # New registered identity has no baseline, not a proven zero usage history.
        later = self.create()["device"]["id"]
        code, _, raw = self.request(path="/v1/admin/devices/"+later+"/history", token=self.admin)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["state"], "no_observations")
        self.assertIsNone(json.loads(raw)["source_available"])
        # Public API denies even an administrator token before history reading.
        self.server.public_only = True
        with mock.patch.object(self.server.history_reader, "read") as read:
            self.assertEqual(self.request(path=path, token=self.admin)[0], 404)
            self.assertEqual(self.request(path=path, token=first["client_token"])[0], 404)
            read.assert_not_called()

    def test_history_unavailable_and_invalid_source_are_redacted(self):
        from backend.bynet import activity
        identity = self.create()["device"]["id"]
        path = "/v1/admin/devices/" + identity + "/history"
        self.assertEqual(self.request(path=path, token=self.admin)[0], 503)
        with self.assertRaises(Error):
            activity.Reader(self.root/"state.sqlite3", state_root=self.root)
        with self.assertRaises(Error):
            activity.Reader(self.root/"history.sqlite3", state_root=self.root)
        with self.assertRaises(Error):
            activity.Reader("relative/history.sqlite3", state_root=self.root)
        target = self.root / "history" / "history.sqlite3"
        target.parent.mkdir(mode=0o700)
        target.symlink_to(self.root/"state.sqlite3")
        self.server.history_reader = activity.Reader(target, state_root=self.root)
        code, _, raw = self.request(path=path, token=self.admin)
        self.assertEqual(code, 503)
        self.assertNotIn(str(target), raw.decode())
        self.assertEqual(json.loads(raw)["error"]["code"], "history_unavailable")
        with self.assertRaises(Error):
            Server(("127.0.0.1", 0), self.store, public_only=True,
                   history_reader=self.server.history_reader)

    def test_status_fields_are_available_on_both_scoped_api_surfaces(self):
        first = self.create()
        for public in (False, True):
            self.server.public_only = public
            for path, token in (("/v1/client/status", first["client_token"]),
                                ("/s/"+first["client_token"]+"/status", None)):
                code, _, raw = self.request(path=path, token=token)
                self.assertEqual(code, 200)
                data = json.loads(raw)
                self.assertEqual(data["validity_state"], "awaiting_first_use")
                self.assertEqual(data["validity_remaining_seconds"], REQUEST["validity_seconds"])
                self.assertEqual(data["validity_elapsed_seconds"], 0)
                self.assertEqual(data["activity_state"], "unknown")
                self.assertEqual(data["tunnel_state"], "unknown")
                self.assertIn("observed_at", data)

    def test_password_login_and_session_scope(self):
        from backend.bynet import admin_auth
        self.server.admin_sessions = admin_auth.Sessions()
        path = "/v1/admin/login"
        password = "Synthetic private password"
        code, headers, raw = self.request("POST", path, data={"password":password})
        self.assertEqual(code, 503)
        self.assertEqual(json.loads(raw)["error"]["code"], "password_setup_required")
        admin_auth.set_password(self.store, password)
        self.assertEqual(self.request("GET", path)[0], 405)
        self.assertEqual(self.request("POST", path, token=self.admin, data={"password":password})[0], 400)
        for headers in ({"Origin":"https://example.invalid"}, {"Sec-Fetch-Site":"cross-site"}):
            self.assertEqual(self.request("POST", path, data={"password":password},headers=headers)[0], 403)
        self.assertEqual(self.request("POST", path, data={"password":"wrong password!!"})[0], 401)
        code, headers, raw = self.request("POST", path, data={"password":password})
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        result = json.loads(raw)
        self.assertEqual(set(result), {"session_token","expires_in"})
        self.assertEqual(result["expires_in"], 3600)
        session = result["session_token"]
        self.assertNotIn(password, raw.decode())
        self.assertEqual(self.request(token=session)[0], 200)
        self.assertEqual(self.request(path="/v1/client/status",token=session)[0], 401)
        self.assertEqual(self.request(token=self.admin)[0], 200)
        self.server.public_only = True
        self.assertEqual(self.request("POST",path,data={"password":password})[0],405)
        self.assertEqual(self.request(token=session)[0],404)
        self.server.public_only = False
        self.assertEqual(self.request("POST","/v1/admin/logout",token=session,data={})[0],200)
        self.assertEqual(self.request(token=session)[0],401)
        self.assertEqual(self.request(token=self.admin)[0],200)

    def test_unauthorized_requests_are_consistent(self):
        for method, path in (("GET", "/v1/admin/devices"), ("POST", "/v1/admin/devices"),
                             ("GET", "/v1/client/status"), ("GET", "/v1/client/profile")):
            status, _, raw = self.request(method, path, data={} if method == "POST" else None)
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(raw)["error"]["code"], "unauthorized")
        self.assertEqual(self.request(token="invalid")[0], 401)

    def test_create_envelope_scoping_rotation_and_secret_redaction(self):
        first, second = self.create(), self.create()
        self.assertEqual(set(first), {"device", "client_token", "subscription_url", "status_url"})
        self.assertIsNone(first["subscription_url"])
        token, identity = first["client_token"], first["device"]["id"]
        status, headers, raw = self.request(path="/v1/client/status", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["id"], identity)
        self.assertNotEqual(json.loads(raw)["id"], second["device"]["id"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(self.request(token=token)[0], 401)
        status, _, raw = self.request("POST", "/v1/admin/devices/" + identity + "/rotate-token", self.admin, {})
        rotated = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertEqual(set(rotated), set(first))
        self.assertEqual(self.request(path="/s/" + token + "/status")[0], 401)
        self.assertEqual(self.request(path="/s/" + rotated["client_token"] + "/status")[0], 200)
        listed = self.request(token=self.admin)[2].decode()
        row = self.store.get(identity)
        for secret in (token, self.admin, row["transport_id"], row["token_hash"]):
            self.assertFalse(secret in listed, "Status listing exposed a credential")

    def test_subscription_recovery_is_admin_only_read_and_preserves_identity(self):
        first=self.create()
        identity,token=first["device"]["id"],first["client_token"]
        path="/v1/admin/devices/"+identity+"/subscription"
        before=self.store.get(identity)
        self.assertEqual(self.request(path=path)[0],401)
        self.assertEqual(self.request(path=path,token=token)[0],401)
        self.assertEqual(self.request("POST",path,token=self.admin,data={})[0],405)
        self.assertEqual(self.request(path=path,token=self.admin,headers={"Origin":"https://other.invalid"})[0],403)
        for _ in range(2):
            code,headers,raw=self.request(path=path,token=self.admin)
            self.assertEqual(code,200)
            self.assertEqual(headers["Cache-Control"],"no-store")
            self.assertEqual(json.loads(raw)["client_token"],token)
        self.assertEqual(self.store.get(identity),before)
        self.assertNotIn(token,self.request(token=self.admin)[2].decode())
        self.server.public_only=True
        with mock.patch.object(self.store,"recover_subscription",side_effect=AssertionError("private route reached")):
            self.assertEqual(self.request(path=path,token=self.admin)[0],404)
        self.server.public_only=False
        with self.store.transaction():
            self.store.db.execute("DELETE FROM meta WHERE key=?",(self.store._subscription_nonce_key(identity),))
        code,_,raw=self.request(path=path,token=self.admin)
        self.assertEqual(code,409)
        self.assertEqual(json.loads(raw)["error"]["code"],"subscription_legacy")
        self.assertEqual(self.request(path="/v1/client/status",token=token)[0],200)

    def test_directional_status_is_scoped_to_authenticated_profile(self):
        first, second = self.create(), self.create()
        for envelope, up, down in ((first, 7, 11), (second, 200, 300)):
            identity = envelope["device"]["id"]
            epoch, _ = self.store.begin_epoch(identity)
            self.store.account(identity, epoch, up, down)
            for path, token in (("/v1/client/status", envelope["client_token"]),
                                ("/s/" + envelope["client_token"] + "/status", None)):
                code, headers, raw = self.request(path=path, token=token)
                data = json.loads(raw)
                self.assertEqual(code, 200)
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual((data["id"], data["upload_bytes"], data["download_bytes"]), (identity, up, down))
                self.assertEqual(data["used_bytes"], up + down)
                self.assertNotIn("directional_baseline", raw.decode())
        other_id = second["device"]["id"]
        for path in ("/v1/admin/devices", "/v1/admin/devices/" + other_id,
                     "/v1/admin/devices/" + other_id + "/profile"):
            self.assertEqual(self.request(path=path, token=first["client_token"])[0], 401)
        self.assertIn(self.request(path="/v1/client/status?device_id=" + other_id,
                                   token=first["client_token"])[0], (400, 404))
        listed = json.loads(self.request(token=self.admin)[2])["devices"]
        self.assertEqual({d["id"]: d["upload_bytes"] for d in listed},
                         {first["device"]["id"]: 7, other_id: 200})

    def test_profile_requires_registered_live_enforcement_but_status_is_available(self):
        created = self.create()
        token, identity = created["client_token"], created["device"]["id"]
        self.assertEqual(self.request(path="/v1/client/profile", token=token)[0], 503)
        self.assertEqual(self.request(path="/v1/admin/devices/" + "0" * 32 + "/profile", token=self.admin)[0], 404)
        self.store.mutate(identity, "revoke", {})
        self.assertEqual(self.request(path="/v1/client/profile", token=token)[0], 403)
        status, _, raw = self.request(path="/s/" + token + "/status")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["status"], "revoked")

    def test_authenticated_profile_route_returns_private_attachment(self):
        created = self.create()
        identity, token = created["device"]["id"], created["client_token"]
        with mock.patch.object(profile, "render", return_value={"log": {"disabled": True}}) as rendered:
            for path, credential in (("/v1/client/profile", token),
                                     ("/s/" + token + "/profile.json", None),
                                     ("/v1/admin/devices/" + identity + "/profile", self.admin)):
                code, headers, raw = self.request(path=path, token=credential)
                self.assertEqual(code, 200)
                self.assertEqual(headers["Content-Disposition"], 'attachment; filename="bynet-profile.json"')
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual(json.loads(raw), {"log": {"disabled": True}})
                self.assertEqual(rendered.call_args.args[1], identity)

    def test_three_profile_delivery_routes_return_identical_native_configuration(self):
        # A registered synthetic domain profile with a real renderer, no
        # certificate/key reads or operational data. Compare actual bytes,
        # not just the route's mock identity.
        import ipaddress
        settings = profile.Settings(
            "192.0.2.1", "vpn.example.com", "", 19000, 19100,
            "/synthetic/xray", "26.2.6", "/synthetic/cert", "/synthetic/key",
            public_base_url="https://vpn.example.com",
            connect_endpoint="vpn.example.com", tls_trust="system")
        self.server.settings = settings
        device, token = self.store.create(dict(REQUEST, core_version="1.14.7"))
        identity = device["id"]
        self.store.begin_epoch(identity)
        self.store.acknowledge(identity, self.store.clock()+7, settings.fingerprint())
        envelope = profile.envelope(device, token, settings)
        self.assertEqual(envelope["subscription_url"], "https://vpn.example.com/s/"+token+"/profile.json")
        replies = []
        with mock.patch.object(ipaddress.IPv4Address, "is_global",
                               new_callable=mock.PropertyMock, return_value=True):
            for path, credential in (("/v1/admin/devices/"+identity+"/profile", self.admin),
                                     ("/v1/client/profile", token),
                                     ("/s/"+token+"/profile.json", None)):
                code, headers, raw = self.request(path=path, token=credential)
                self.assertEqual(code, 200)
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual(headers["Content-Disposition"], 'attachment; filename="bynet-profile.json"')
                replies.append(raw)
        self.assertEqual(replies[0], replies[1])
        self.assertEqual(replies[0], replies[2])
        result = json.loads(replies[0])
        self.assertEqual(result["outbounds"][0]["uuid"], self.store.get(identity)["transport_id"])
        self.assertTrue(any(x["tag"] == "bynet-portal-direct" for x in result["outbounds"]))
        self.assertEqual(result["route"]["final"], "bynet")

    def test_managed_endpoint_mode_api_and_three_equivalent_profile_downloads(self):
        import ipaddress
        request=dict(REQUEST,core_version="1.14.7",endpoint_mode="direct_ip")
        self.assertEqual(self.request("POST",token=self.admin,data=request)[0],409)
        self.assertEqual(len(self.store.listing()),0)
        settings=profile.Settings("192.0.2.1","vpn.example.com","",19000,19100,
            "/synthetic/xray","26.2.6","/synthetic/cert","/synthetic/key",
            public_base_url="https://vpn.example.com",connect_endpoint="vpn.example.com",tls_trust="system")
        self.server.settings=settings
        code,_,raw=self.request("POST",token=self.admin,data=request)
        self.assertEqual(code,201)
        env=json.loads(raw);identity=env["device"]["id"];token=env["client_token"]
        self.assertEqual(env["device"]["endpoint_mode"],"direct_ip")
        self.store.begin_epoch(identity)
        self.store.acknowledge(identity,self.store.clock()+7,settings.fingerprint())
        before=self.store.get(identity)
        endpoint="/v1/admin/devices/"+identity+"/endpoint-mode"
        self.assertEqual(self.request("POST",endpoint,token,{"endpoint_mode":"default"})[0],401)
        self.assertEqual(self.request("GET",endpoint,self.admin)[0],405)
        with mock.patch.object(ipaddress.IPv4Address,"is_global",new_callable=mock.PropertyMock,return_value=True):
            def profiles():
                results=[]
                for path,credential in (("/v1/admin/devices/"+identity+"/profile",self.admin),
                                         ("/v1/client/profile",token),
                                         ("/s/"+token+"/profile.json",None)):
                    status,headers,body=self.request(path=path,token=credential)
                    self.assertEqual(status,200)
                    self.assertEqual(headers["Cache-Control"],"no-store")
                    results.append(body)
                self.assertEqual(results[0],results[1])
                self.assertEqual(results[0],results[2])
                return json.loads(results[0])
            direct=profiles()
            self.assertEqual(direct["outbounds"][0]["server"],settings.server)
            self.assertNotIn("domain_resolver",direct["outbounds"][0])
            code,_,body=self.request("POST",endpoint,self.admin,{"endpoint_mode":"default"})
            self.assertEqual(code,200)
            self.assertEqual(json.loads(body)["endpoint_mode"],"default")
            ordinary=profiles()
            self.assertEqual(ordinary["outbounds"][0]["server"],settings.connect_endpoint)
            ordinary["outbounds"][0]["server"]=settings.server
            ordinary["outbounds"][0].pop("domain_resolver")
            self.assertEqual(ordinary,direct)
        self.assertEqual(self.store.get(identity),before)
        code,_,raw=self.request(path="/v1/admin/devices/"+identity+"/subscription",token=self.admin)
        self.assertEqual(code,200)
        self.assertEqual(json.loads(raw)["subscription_url"],env["subscription_url"])
        self.server.public_only=True
        try:
            self.assertEqual(self.request("POST",endpoint,self.admin,{"endpoint_mode":"direct_ip"})[0],405)
            self.assertEqual(self.request("GET",endpoint,self.admin)[0],404)
        finally:
            self.server.public_only=False

    def test_host_origin_and_csrf_protection(self):
        for headers in ({"Host": "attacker.invalid"}, {"Origin": "null"}, {"Origin": "https://attacker.invalid"},
                        {"Sec-Fetch-Site": "cross-site"}, {"Host": "localhost"}):
            self.assertEqual(self.request("POST", token=self.admin, data=REQUEST, headers=headers)[0], 403)
        allowed = {"Origin": "http://127.0.0.1:" + str(self.server.server_port)}
        self.assertEqual(self.request("POST", token=self.admin, data=REQUEST, headers=allowed)[0], 201)
        self.assertNotIn("Access-Control-Allow-Origin", self.request(path="/health")[1])

    def test_raw_duplicate_headers_and_payload_limits(self):
        port = self.server.server_port
        for extra in ("Host: localhost:1\r\n", "Transfer-Encoding: chunked\r\n", "Origin: null\r\n"):
            raw = self.raw_request((f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n" + extra + "\r\n").encode())
            self.assertNotIn(b"200 OK", raw)
        self.assertEqual(self.request("POST", token=self.admin, data={"label": "x" * 20000})[0], 413)
        self.assertEqual(self.request("POST", token=self.admin, data={}, headers={"Content-Type": "text/plain"})[0], 415)
        for path in ("/v1/client/status?token=redacted", "/static/../state.sqlite3", "/static/%2e%2e/state.sqlite3"):
            self.assertIn(self.request(path=path)[0], (400, 404))

    def test_mutation_http_flow(self):
        created = self.create()
        base = "/v1/admin/devices/" + created["device"]["id"]
        for action, expected in (("disable", "disabled"), ("enable", "active"), ("revoke", "revoked")):
            code, _, raw = self.request("POST", base + "/" + action, self.admin, {})
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)["status"], expected)
        self.assertEqual(self.request("POST", base + "/enable", self.admin, {})[0], 409)
        self.assertEqual(self.request("POST", base + "/renew", self.admin, {"reset_usage": True})[0], 409)
        self.assertEqual(self.request("GET", base + "/disable", self.admin)[0], 405)

    def test_static_allowlist_csp_and_symlink_refusal(self):
        assets = self.root / "assets"
        assets.mkdir()
        (assets / "index.html").write_text("synthetic index")
        (assets / "bynet.css").write_text("/* synthetic */")
        (assets / "bynet.js").symlink_to(self.root / "admin.token")
        status, headers, raw = self.request(path="/")
        self.assertEqual((status, raw), (200, b"synthetic index"))
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(self.request(path="/static/bynet.css")[0], 200)
        self.assertEqual(self.request(path="/static/bynet.js")[0], 404)
        self.assertEqual(self.request(path="/admin.token")[0], 404)

    def test_request_paths_and_internal_failures_never_logged(self):
        created = self.create()
        output = io.StringIO()
        with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
            with mock.patch.object(self.store, "listing", side_effect=RuntimeError("synthetic-secret-path")):
                code, _, raw = self.request(token=self.admin)
            self.request(path="/s/" + created["client_token"] + "/status")
        self.assertEqual(code, 503)
        self.assertNotIn(b"synthetic-secret-path", raw)
        self.assertEqual(output.getvalue(), "")

    def test_user_portal_static_mime_allowlist_and_service_worker_scope(self):
        assets = self.root / "assets"
        client = assets / "client"
        client.mkdir(parents=True)
        for name, value in (("index.html", "synthetic portal"), ("sw.js", "/* synthetic worker */"),
                            ("manifest.webmanifest", "{}"), ("icon-192.png", "synthetic image")):
            (client / name).write_text(value)
        self.assertEqual(self.request(path="/app/")[0], 200)
        self.assertEqual(self.request(path="/app")[1]["Location"], "/app/")
        for name, mime in (("sw.js", "text/javascript"), ("manifest.webmanifest", "application/manifest+json"),
                           ("icon-192.png", "image/png")):
            code, headers, _ = self.request(path="/app/" + name)
            self.assertEqual(code, 200)
            self.assertTrue(headers["Content-Type"].startswith(mime))
            self.assertNotIn("Service-Worker-Allowed", headers)  # Default scope stays /app/.
        self.assertEqual(self.request(path="/app/../admin.token")[0], 404)
        (client / "portal.js").symlink_to(self.root / "admin.token")
        self.assertEqual(self.request(path="/app/portal.js")[0], 404)

    def test_loopback_only_and_no_unrequested_options(self):
        with self.assertRaises(Error):
            Server(("0.0.0.0", 0), self.store)
        self.assertEqual(self.request("OPTIONS", "/health")[0], 405)


class HTTPNetworkTests(HTTPTests):
    """The same wire contract over actual TCP, explicitly skipped if prohibited."""
    def setUp(self):
        super().setUp()
        try:
            self.server = Server(("127.0.0.1", 0), self.store, static=self.root / "assets")
        except PermissionError:
            self.skipTest("Environment prohibits loopback sockets; stream HTTP tests still run")
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .02})
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def raw_request(self, raw):
        result = bytearray()
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=3) as sock:
            sock.sendall(raw)
            while chunk := sock.recv(65536):
                result.extend(chunk)
        return bytes(result)


class PublicHTTPTests(unittest.TestCase):
    """The customer listener denies administration independently of a proxy."""
    request = HTTPTests.request
    raw_request = HTTPTests.raw_request

    def setUp(self):
        HTTPTests.setUp(self)
        self.server.public_only = True
        self.server.server_port = 8789
        assets = self.root / "assets"
        (assets / "client").mkdir(parents=True)
        (assets / "index.html").write_text("synthetic private administration")
        (assets / "client" / "index.html").write_text("synthetic customer portal")

    def create(self, **changes):
        return self.store.create(dict(REQUEST, **changes))

    def test_admin_unknown_and_private_assets_fail_before_auth_even_with_admin_token(self):
        with mock.patch.object(self.store, "authenticate", side_effect=AssertionError("auth reached")) as auth:
            for path in ("/", "/static/bynet.js", "/static/bynet.css", "/health", "/v1/admin/devices",
                         "/v1/admin/devices/" + "0" * 32 + "/profile", "/app/admin.token", "/unknown"):
                code, _, body = self.request(path=path, token=self.admin)
                self.assertEqual(code, 404)
                self.assertNotIn(b"synthetic private administration", body)
            for method in ("POST", "PUT", "DELETE", "OPTIONS", "HEAD"):
                self.assertEqual(self.request(method, "/v1/client/status", self.admin)[0], 405)
            auth.assert_not_called()

    def test_only_exact_reviewed_font_assets_are_public(self):
        client = self.root / "assets" / "client"
        for weight in ("regular", "semibold", "bold"):
            name = "vazirmatn-" + weight + ".woff2"
            raw = b"wOF2 synthetic " + weight.encode()
            (client / name).write_bytes(raw)
            code, headers, body = self.request(path="/app/" + name)
            self.assertEqual((code, body), (200, raw))
            self.assertEqual(headers["Content-Type"], "font/woff2")
            self.assertEqual(headers["Cache-Control"], "no-store")
        (client / "other.woff2").write_bytes(b"synthetic unknown font")
        self.assertEqual(self.request(path="/app/other.woff2")[0], 404)
        (client / "vazirmatn-license.txt").write_text("synthetic license")
        self.assertEqual(self.request(path="/app/vazirmatn-license.txt")[0], 200)

    def test_client_credentials_are_separate_from_administration(self):
        device, token = self.create()
        for path in ("/v1/client/status", "/v1/client/profile"):
            self.assertEqual(self.request(path=path)[0], 401)
            self.assertEqual(self.request(path=path, token=self.admin)[0], 401)
        self.assertEqual(self.request(path="/s/" + self.admin + "/status")[0], 401)
        for path, credential in (("/v1/client/status", token), ("/s/" + token + "/status", None)):
            code, headers, body = self.request(path=path, token=credential)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["id"], device["id"])
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
            self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual(self.request(path="/v1/client/profile", token=token)[0], 503)

    def test_disabled_expired_exhausted_status_remains_visible_but_profiles_fail_closed(self):
        from backend.bynet.state import stamp
        for state in ("disabled", "expired", "exhausted"):
            changes = {"expires_at": stamp(self.store.now() - 10)} if state == "expired" else {}
            device, token = self.create(**changes)
            if state == "disabled":
                self.store.mutate(device["id"], "disable", {})
            if state == "exhausted":
                epoch, _ = self.store.begin_epoch(device["id"])
                self.store.account(device["id"], epoch, REQUEST["quota_bytes"], 0)
            for path, credential in (("/v1/client/status", token), ("/s/" + token + "/status", None)):
                code, _, body = self.request(path=path, token=credential)
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["status"], state)
            self.assertEqual(self.request(path="/v1/client/profile", token=token)[0], 403)
            self.assertEqual(self.request(path="/s/" + token + "/profile.json")[0], 403)

    def test_rotated_and_revoked_credentials_are_denied_publicly(self):
        device, token = self.create()
        _, replacement = self.store.mutate(device["id"], "rotate-token", {})
        self.assertEqual(self.request(path="/s/" + token + "/status")[0], 401)
        self.assertEqual(self.request(path="/v1/client/status", token=token)[0], 401)
        self.assertEqual(self.request(path="/v1/client/status", token=replacement)[0], 200)
        self.store.mutate(device["id"], "revoke", {})
        with mock.patch.object(profile, "render") as rendered:
            for path, credential in (("/v1/client/status", replacement), ("/v1/client/profile", replacement),
                                     ("/s/" + replacement + "/status", None),
                                     ("/s/" + replacement + "/profile.json", None)):
                self.assertEqual(self.request(path=path, token=credential)[0], 401)
            rendered.assert_not_called()

    def test_raw_target_cannot_normalize_into_public_or_admin_routes(self):
        _, token = self.create()
        paths = ("//app/", "///app/", "/app/../", "/app/../v1/admin/devices",
                 "/app/%2e%2e/v1/admin/devices", "/%61pp/", "/app/%252e%252e/",
                 "/app/./index.html", "/app//index.html", "/App/", "/app/?", "/app/?token=x",
                 "/app/#x", "/app/\\index.html", "https://vpn.example.com/app/",
                 "/s/" + token + "/profileXjson", "/s/" + token + "/status/extra")
        with mock.patch.object(self.store, "authenticate", side_effect=AssertionError("auth reached")) as auth:
            for path in paths:
                self.assertIn(self.request(path=path, token=self.admin)[0], (400, 404))
            auth.assert_not_called()

    def test_public_host_origin_and_duplicates_remain_strict(self):
        _, token = self.create()
        for headers in ({"Host": "vpn.example.com"}, {"Origin": "https://vpn.example.com"},
                        {"Origin": "null"}, {"Sec-Fetch-Site": "same-site"},
                        {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "unexpected"}):
            self.assertEqual(self.request(path="/v1/client/status", token=token, headers=headers)[0], 403)
        host = "127.0.0.1:" + str(self.server.server_port)
        for extra in ("Host: " + host + "\r\n", "Origin: http://" + host + "\r\nOrigin: http://" + host + "\r\n",
                      "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: none\r\n"):
            raw = self.raw_request(("GET /app/ HTTP/1.1\r\nHost: " + host + "\r\n" + extra + "\r\n").encode())
            self.assertNotIn(b"200 OK", raw)
        headers = {"Origin": "http://" + host, "Sec-Fetch-Site": "same-origin"}
        self.assertEqual(self.request(path="/v1/client/status", token=token, headers=headers)[0], 200)

    def test_portal_allowlist_and_no_secret_or_path_logging(self):
        self.assertEqual(self.request(path="/app/")[2], b"synthetic customer portal")
        self.assertEqual(self.request(path="/app")[1]["Location"], "/app/")
        (self.root / "assets" / "client" / "portal.js").symlink_to(self.root / "admin.token")
        self.assertEqual(self.request(path="/app/portal.js")[0], 404)
        _, token = self.create()
        output = io.StringIO()
        with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
            self.request(path="/s/" + token + "/status")
            with mock.patch.object(self.store, "status", side_effect=RuntimeError("synthetic-secret-path")):
                code, headers, body = self.request(path="/s/" + token + "/status")
        self.assertEqual(code, 503)
        self.assertNotIn(b"synthetic-secret-path", body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(output.getvalue(), "")


class PublicHTTPNetworkTests(PublicHTTPTests):
    """Synthetic customer contract over an ephemeral IPv4 loopback listener."""
    def test_complete_large_public_response(self):
        payload = (b"synthetic response 0123456789\n" * 38000)[:1024*1024]
        (self.root / "assets" / "client" / "zxing.min.js").write_bytes(payload)
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            conn.request("GET", "/app/zxing.min.js")
            reply = conn.getresponse()
            self.assertEqual(reply.status, 200)
            self.assertEqual(int(reply.getheader("Content-Length")), len(payload))
            self.assertEqual(reply.read(), payload)
        finally:
            conn.close()

    raw_request = HTTPNetworkTests.raw_request
    stop = HTTPNetworkTests.stop

    def setUp(self):
        super().setUp()
        try:
            self.server = Server(("127.0.0.1", 0), self.store,
                                 static=self.root / "assets", public_only=True)
        except PermissionError:
            self.skipTest("Environment prohibits loopback sockets; stream HTTP tests still run")
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .02})
        self.thread.start()
        self.addCleanup(self.stop)


if __name__ == "__main__":
    unittest.main()
