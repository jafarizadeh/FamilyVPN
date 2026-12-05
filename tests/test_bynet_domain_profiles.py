"""Synthetic/offline DNS endpoint and TLS trust contracts; no live profile data."""
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from backend.bynet import private, profile
from backend.bynet.errors import Error
from backend.bynet.state import Store
from scripts import bynet_domain_profile as domain
from scripts import external_client_profile as trial
from test_bynet_state import REQUEST

HOST = "vpn.example.com"
HOME = "192.0.2.1"
IDENTIFIER = "00000000-0000-4000-8000-000000000001"


@contextmanager
def documentation_ipv4():
    # Keep parsing, reserved/multicast rejection and all other validation real.
    # Bypass only the global classification of this documentation-range fixture.
    with mock.patch.object(ipaddress.IPv4Address, "is_global",
                           new_callable=mock.PropertyMock, return_value=True):
        yield


def value_paths(value, target, prefix=()):
    if value == target:
        yield prefix
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from value_paths(child, target, prefix + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from value_paths(child, target, prefix + (index,))


class DomainProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_temp = tempfile.TemporaryDirectory(prefix="bynet-domain-ca-")
        root = Path(cls.cert_temp.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST,
                        "-addext", "basicConstraints=critical,CA:TRUE",
                        "-keyout", str(root / "key"), "-out", str(root / "ca")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=20)
        cls.ca = (root / "ca").read_text()

    @classmethod
    def tearDownClass(cls):
        cls.cert_temp.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-domain-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.settings = profile.Settings(
            HOME, HOST, self.ca, 19000, 19100, "/synthetic/xray", "26.2.6",
            "/synthetic/certificate", "/synthetic/key")

    def render(self, *, mode="android", trust="system", endpoint=HOST, **changes):
        args = dict(server=HOME, port=19000, identifier=IDENTIFIER,
                    ca_pem="" if trust == "system" else self.ca, server_name=HOST,
                    mode=mode, connect_endpoint=endpoint, tls_trust=trust)
        args.update(changes)
        with documentation_ipv4():
            return domain.render_tls(**args)

    def test_domain_bootstrap_dependency_graph_has_no_tunnel_cycle(self):
        for mode in ("android", "ios"):
            with self.subTest(mode=mode):
                result = self.render(mode=mode)
                dns = {server["tag"]: server for server in result["dns"]["servers"]}
                vpn = result["outbounds"][0]
                self.assertEqual(vpn["server"], HOST)
                self.assertEqual(vpn["domain_resolver"],
                                 {"server": "dns-bootstrap", "strategy": "ipv4_only"})
                # Trace actual configured dependencies from application DNS:
                # dns-tunnel -> bynet -> dns-bootstrap -> numeric HTTPS server.
                dependencies = {vpn["tag"]: [vpn["domain_resolver"]["server"]]}
                for tag, server in dns.items():
                    ipaddress.IPv4Address(server["server"])
                    self.assertNotIn("domain_resolver", server)
                    dependencies[tag] = [server["detour"]] if "detour" in server else []
                def walk(tag, seen=()):
                    self.assertNotIn(tag, seen, "Resolver configuration contains a dial cycle")
                    for child in dependencies[tag]:
                        walk(child, seen + (tag,))
                walk(result["dns"]["final"])
                self.assertEqual(dependencies, {
                    "bynet": ["dns-bootstrap"], "dns-tunnel": ["bynet"], "dns-bootstrap": []})
                self.assertEqual(dns["dns-bootstrap"]["type"], "https")
                self.assertEqual(dns["dns-bootstrap"]["server_port"], 443)
                self.assertEqual(dns["dns-bootstrap"]["path"], "/dns-query")
                self.assertEqual(result["route"].get("auto_detect_interface", False),
                                 mode == "android")

    def test_bootstrap_is_reachable_only_from_engine_endpoint_resolution(self):
        result = self.render()
        self.assertEqual(set(value_paths(result, "dns-bootstrap")), {
            ("dns", "servers", 1, "tag"),
            ("outbounds", 0, "domain_resolver", "server")})
        self.assertEqual(result["dns"]["final"], "dns-tunnel")
        self.assertFalse(result["dns"].get("rules"))
        self.assertNotIn("default_domain_resolver", result["route"])
        self.assertNotIn("independent_cache", result["dns"])
        resolve = [rule for rule in result["route"]["rules"] if rule["action"] == "resolve"]
        self.assertEqual(resolve, [
            {"action": "resolve", "server": "dns-tunnel", "strategy": "ipv4_only"}])
        self.assertIn({"port": 53, "action": "hijack-dns"}, result["route"]["rules"])
        # An application query for the endpoint receives the same tunneled DNS
        # policy as any other name; there is no domain-based bootstrap exception.
        self.assertNotIn(HOST, json.dumps(result["dns"]))
        self.assertEqual(result["route"]["final"], "bynet")

    def test_no_application_direct_outbound_or_failure_fallback(self):
        for mode in ("android", "ios", "lab"):
            with self.subTest(mode=mode):
                result = self.render(mode=mode)
                self.assertEqual([(o["type"], o["tag"]) for o in result["outbounds"]],
                                 [("vless", "bynet")])
                self.assertEqual(result["route"]["final"], "bynet")
                self.assertFalse(any("outbound" in rule for rule in result["route"]["rules"]))
                self.assertNotIn("selector", json.dumps(result))
                self.assertNotIn("fallback", json.dumps(result))
                self.assertIn({"ip_version": 6, "action": "reject"}, result["route"]["rules"])
                self.assertIn({"ip_is_private": True, "action": "reject"}, result["route"]["rules"])
                self.assertIn({"ip_cidr": [HOME + "/32"], "action": "reject"},
                              result["route"]["rules"])
                inbound = result["inbounds"][0]
                if mode == "lab":
                    self.assertEqual(inbound["listen"], "127.0.0.1")
                else:
                    self.assertEqual(inbound["type"], "tun")
                    self.assertTrue(inbound["auto_route"])
                    self.assertNotIn("listen_port", inbound)
                    self.assertNotIn("route_exclude_address", inbound)

    def test_exact_portal_direct_exception_and_unchanged_default_policy(self):
        for mode in ("android", "ios", "lab"):
            baseline=self.render(mode=mode)
            result=self.render(mode=mode, portal_host=HOST)
            self.assertEqual(result["dns"]["rules"], [
                {"domain": [HOST], "action": "route", "server": "dns-bootstrap"}])
            self.assertEqual(result["dns"]["servers"], baseline["dns"]["servers"])
            self.assertEqual(result["dns"]["final"], "dns-tunnel")
            self.assertEqual(result["outbounds"], baseline["outbounds"] + [
                {"type": "direct", "tag": "bynet-portal-direct",
                 "domain_resolver":{"server":"dns-bootstrap","strategy":"ipv4_only"}}])
            rules=result["route"]["rules"]
            self.assertEqual(rules[:2]+rules[3:],baseline["route"]["rules"])
            self.assertEqual(rules[2], {"ip_cidr":[HOME+"/32"], "network":"tcp",
                "port":443,"action":"route","outbound":"bynet-portal-direct",
                "override_address":HOME,"override_port":443})
            self.assertEqual([r for r in rules if r.get("outbound")=="bynet-portal-direct"],[rules[2]])
            self.assertFalse(any(r.get("action")=="sniff" for r in rules))
            self.assertEqual(result["route"]["final"],"bynet")
            self.assertEqual(result["inbounds"],baseline["inbounds"])
            self.assertFalse(any("route_exclude_address" in i for i in result["inbounds"]))
            self.assertNotIn("default_domain_resolver",result["route"])
        for changes in ({"portal_host":"other.example.com"},{"portal_host":HOST,"endpoint":None},
                        {"portal_host":HOST,"trust":"private_ca"},{"portal_host":HOST,"server_name":"other.example.com"}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.render(**changes)

    def test_backend_enables_portal_only_for_matching_system_origin(self):
        base=replace(self.settings,ca_pem="",connect_endpoint=HOST,tls_trust="system")
        for platform in ("android","ios"):
            for origin in ("https://"+HOST, "https://"+HOST+":443", None,
                           "https://other.example.com"):
                settings=replace(base,public_base_url=origin)
                self.assertEqual(settings.fingerprint(),base.fingerprint())
                store,identity=self.register(settings,platform=platform)
                before=store.get(identity)
                with documentation_ipv4():
                    result=profile.render(store,identity,settings)
                self.assertEqual(store.get(identity),before)
                self.assertEqual(result["outbounds"][0]["uuid"],before["transport_id"])
                expected=origin in ("https://"+HOST,"https://"+HOST+":443")
                self.assertEqual(any(o["type"]=="direct" for o in result["outbounds"]),expected)

    def test_system_trust_never_embeds_private_ca_or_disables_verification(self):
        for mode in ("android", "ios"):
            with self.subTest(mode=mode):
                result = self.render(mode=mode)
                tls = result["outbounds"][0]["tls"]
                self.assertEqual(tls, {"enabled": True, "server_name": HOST,
                                      "insecure": False, "min_version": "1.2"})
                self.assertEqual(result["certificate"], {"store": "system"})
                for server in result["dns"]["servers"]:
                    self.assertTrue(server["tls"]["enabled"])
                    self.assertIs(server["tls"]["insecure"], False)
                    self.assertTrue(server["tls"]["server_name"])
                self.assertEqual(result["log"], {"disabled": True})
        for ca in (self.ca, " ", None, False):
            with self.subTest(ca_type=type(ca).__name__), self.assertRaises(ValueError):
                self.render(ca_pem=ca)
        with self.assertRaises(ValueError):
            self.render(trust="insecure")

    def test_optional_private_ca_domain_keeps_explicit_anchor(self):
        result = self.render(trust="private_ca")
        self.assertEqual(result["outbounds"][0]["tls"]["certificate"], self.ca.strip())
        self.assertIs(result["outbounds"][0]["tls"]["insecure"], False)
        self.assertNotIn("certificate", result)
        with self.assertRaises(ValueError):
            self.render(trust="private_ca", ca_pem="not a CA")

    def test_legacy_ip_renderer_result_and_original_trial_logging_unchanged(self):
        for mode in ("android", "ios", "lab"):
            with self.subTest(mode=mode), documentation_ipv4():
                original = trial.render_tls(HOME, 19000, IDENTIFIER, self.ca,
                                            server_name=HOST, mode=mode)
                wrapped = domain.render_tls(HOME, 19000, IDENTIFIER, self.ca,
                                            server_name=HOST, mode=mode)
                self.assertFalse(original["log"]["disabled"])
                original["log"] = {"disabled": True}
                self.assertEqual(wrapped, original)
        result = self.render(endpoint=None)
        self.assertEqual(result["outbounds"][0]["server"], HOME)
        self.assertNotIn("domain_resolver", result["outbounds"][0])
        self.assertEqual(len(result["dns"]["servers"]), 1)

    def test_pure_renderer_never_resolves_or_connects(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("No DNS during rendering")), \
                mock.patch("socket.socket", side_effect=AssertionError("No socket during rendering")):
            self.render()
            self.render(trust="private_ca")

    def test_hostname_rejects_ambiguous_malformed_or_nonpublic_endpoints(self):
        invalid = [None, False, 7, b"vpn.example.com", "", "vpn", HOST.upper(),
                   " " + HOST, HOST + " ", HOST + "\n", HOST + "\x00",
                   "." + HOST, HOST + ".", HOST.replace(".", "..", 1),
                   "_" + HOST, "-" + HOST, HOST.replace("vpn", "vpn-"),
                   "*." + HOST, "https://" + HOST, HOST + ":443", HOST + "/path",
                   "user@" + HOST, HOST + "?x=1", HOST + "#x",
                   HOST.replace(".", "\u3002"), HOST.replace("v", "\u03bd", 1),
                   HOME, "127.1", "0x7f000001", "[::1]", "1.2.3.4",
                   "a" * 64 + "." + HOST, ".".join(["a" * 63] * 4),
                   "xn--a." + HOST]
        invalid += ["vpn." + suffix for suffix in (
            "local", "localhost", "localdomain", "invalid", "test", "example",
            "onion", "internal", "lan", "home", "arpa", "alt")]
        for host in invalid:
            with self.subTest(host=repr(host)), self.assertRaises(ValueError):
                domain.hostname(host, public_endpoint=True)
        self.assertEqual(domain.hostname(HOST, public_endpoint=True), HOST)

    def test_nonpublic_tls_name_retained_only_for_private_trust(self):
        private_name = HOST.rsplit(".", 1)[0] + ".invalid"
        self.assertEqual(domain.hostname(private_name), private_name)
        with self.assertRaises(ValueError):
            self.render(server_name=private_name)
        self.render(trust="private_ca", server_name=private_name)

    def test_domain_does_not_replace_required_numeric_security_address(self):
        for server in (HOST, "127.0.0.1", "10.0.0.1", "224.0.0.1", "::1", HOME):
            with self.subTest(server=server), self.assertRaises(ValueError):
                domain.render_tls(server, 19000, IDENTIFIER, "", server_name=HOST,
                                  mode="android", connect_endpoint=HOST, tls_trust="system")
        for change in ({"port": True}, {"port": 0}, {"identifier": "not-a-uuid"},
                       {"mode": "unknown"}, {"lab_port": 1080}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.render(**change)

    def write_settings(self, **changes):
        value = {"server": HOME, "server_name": HOST, "ca_file": "ca.pem",
                 "port_start": 19000, "api_port_start": 19100,
                 "xray_binary": "xray", "xray_version": "26.2.6",
                 "certificate_file": "server.pem", "key_file": "server.key"}
        value.update(changes)
        if value.get("tls_trust") == "system" and "ca_file" not in changes:
            value.pop("ca_file")
        for name, content in (("ca.pem", self.ca), ("server.pem", "synthetic certificate"),
                              ("server.key", "synthetic key")):
            if not (self.root / name).exists():
                private.write_new(self.root / name, content)
        path = self.root / ("settings-" + str(len(list(self.root.glob("settings-*")))) + ".json")
        private.write_new(path, json.dumps(value))
        return path

    def test_load_legacy_defaults_and_domain_system_settings(self):
        with documentation_ipv4():
            legacy = profile.Settings.load(self.write_settings())
            explicit = profile.Settings.load(self.write_settings(tls_trust="private_ca"))
            system = profile.Settings.load(self.write_settings(
                tls_trust="system", connect_endpoint=HOST))
        self.assertEqual(legacy.tls_trust, "private_ca")
        self.assertIsNone(legacy.connect_endpoint)
        self.assertEqual(legacy.ca_pem, self.ca.strip())
        self.assertEqual(legacy.fingerprint(), explicit.fingerprint())
        self.assertEqual((system.server, system.connect_endpoint, system.server_name),
                         (HOME, HOST, HOST))
        self.assertEqual(system.ca_pem, "")
        self.assertEqual(system.tls_trust, "system")
        self.assertEqual(system.certificate_file, str(self.root / "server.pem"))

    def test_load_system_mode_does_not_read_an_unused_ca(self):
        path = self.write_settings(tls_trust="system", connect_endpoint=HOST)
        (self.root / "ca.pem").unlink()
        with documentation_ipv4():
            loaded = profile.Settings.load(path)
        self.assertEqual(loaded.ca_pem, "")

    def test_load_rejects_unknown_trust_ambiguous_ca_and_bad_hosts(self):
        cases = [{"tls_trust": "none"}, {"tls_trust": None}, {"tls_trust": {}},
                 {"tls_trust": "system", "ca_file": "ca.pem"},
                 {"ca_file": None}, {"connect_endpoint": None}, {"connect_endpoint": HOME},
                 {"connect_endpoint": HOST + "."}, {"connect_endpoint": "https://" + HOST},
                 {"server_name": HOST.replace(".", "..", 1)}, {"insecure": True}]
        for change in cases:
            with self.subTest(change=change), documentation_ipv4(), self.assertRaises(Error):
                profile.Settings.load(self.write_settings(**change))
        for server in (HOST, "127.0.0.1", HOME):
            with self.subTest(server=server), self.assertRaises(Error):
                profile.Settings.load(self.write_settings(server=server, connect_endpoint=HOST))

    def test_fingerprint_preserves_legacy_hash_and_binds_endpoint_and_trust(self):
        settings = self.settings
        legacy_value = [settings.server, settings.server_name, settings.ca_pem.strip(), settings.port_start]
        expected = hashlib.sha256(json.dumps(legacy_value, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(settings.fingerprint(), expected)
        self.assertEqual(replace(settings, ca_pem="\n" + self.ca + "\n").fingerprint(), expected)
        domain_settings = replace(settings, connect_endpoint=HOST)
        system = replace(domain_settings, ca_pem="", tls_trust="system")
        hashes = {settings.fingerprint(), domain_settings.fingerprint(), system.fingerprint(),
                  replace(system, connect_endpoint=None).fingerprint(),
                  replace(system, server="192.0.2.2").fingerprint(),
                  replace(system, connect_endpoint="next." + HOST).fingerprint()}
        self.assertEqual(len(hashes), 6)

    def register(self, settings, *, platform="android", core_version="1.14.7"):
        store = Store.initialize(self.root / ("state-" + str(len(list(self.root.glob("state-*"))))))
        self.addCleanup(store.close)
        device, _ = store.create(dict(REQUEST, platform=platform, core_version=core_version))
        identity = device["id"]
        store.begin_epoch(identity)
        store.acknowledge(identity, store.clock() + 7, settings.fingerprint())
        return store, identity

    def test_backend_renders_registered_system_profiles_for_both_platforms(self):
        settings = replace(self.settings, ca_pem="", connect_endpoint=HOST, tls_trust="system")
        for platform in ("android", "ios"):
            store, identity = self.register(settings, platform=platform)
            with documentation_ipv4(), mock.patch.object(
                    profile, "validate_ca", side_effect=AssertionError("No private CA in system mode")):
                result = profile.render(store, identity, settings)
            self.assertEqual(result["outbounds"][0]["server"], HOST)
            self.assertEqual(result["outbounds"][0]["uuid"], store.get(identity)["transport_id"])
            self.assertEqual(result["log"], {"disabled": True})
            store.mutate(identity, "disable", {})
            with self.assertRaises(Error) as caught:
                profile.render(store, identity, settings)
            self.assertEqual(caught.exception.code, "policy_denied")

    def test_managed_direct_ip_changes_only_initial_dial_address(self):
        settings=replace(self.settings, ca_pem="", connect_endpoint=HOST, tls_trust="system", public_base_url="https://"+HOST)
        for platform in ("android","ios"):
            store,identity=self.register(settings,platform=platform)
            before=store.get(identity)
            with documentation_ipv4():
                ordinary=profile.render(store,identity,settings)
                store.mutate(identity,"endpoint-mode",{"endpoint_mode":"direct_ip"})
                direct=profile.render(store,identity,settings)
                self.assertEqual(store.get(identity),before)
                self.assertEqual(store.status(identity)["endpoint_mode"],"direct_ip")
                self.assertEqual(direct["outbounds"][0]["server"],HOME)
                self.assertNotIn("domain_resolver",direct["outbounds"][0])
                ordinary["outbounds"][0]["server"]=HOME
                ordinary["outbounds"][0].pop("domain_resolver")
                self.assertEqual(direct,ordinary)
                store.db.execute("UPDATE meta SET value='corrupt' WHERE key=?",("endpoint_mode_v1:"+identity,))
                with self.assertRaises(Error) as caught:
                    profile.render(store,identity,settings)
                self.assertEqual(caught.exception.status,503)
                store.mutate(identity,"endpoint-mode",{"endpoint_mode":"default"})
                self.assertEqual(profile.render(store,identity,settings)["outbounds"][0]["server"],HOST)
        self.assertFalse(profile.supports_direct_ip(None))
        self.assertFalse(profile.supports_direct_ip(self.settings))
        self.assertFalse(profile.supports_direct_ip(replace(settings,public_base_url=None)))
        self.assertTrue(profile.supports_direct_ip(settings))

    def test_backend_rejects_stale_endpoint_and_trust_acknowledgements(self):
        store, identity = self.register(self.settings)
        for settings in (replace(self.settings, connect_endpoint=HOST),
                         replace(self.settings, ca_pem="", tls_trust="system")):
            with self.subTest(trust=settings.tls_trust), self.assertRaises(Error) as caught:
                profile.render(store, identity, settings)
            self.assertEqual(caught.exception.code, "unavailable")

    def test_backend_domain_requires_registered_1_14_7(self):
        settings = replace(self.settings, connect_endpoint=HOST)
        store, identity = self.register(settings, core_version="1.12.0")
        with self.assertRaises(Error) as caught:
            profile.render(store, identity, settings)
        self.assertEqual(caught.exception.code, "unsupported_core")

    def test_backend_rechecks_policy_after_domain_certificate_validation(self):
        settings = replace(self.settings, connect_endpoint=HOST)
        store, identity = self.register(settings)
        def revoke(*_):
            store.mutate(identity, "revoke", {})
        with documentation_ipv4(), mock.patch.object(profile, "validate_ca", side_effect=revoke):
            with self.assertRaises(Error) as caught:
                profile.render(store, identity, settings)
        self.assertEqual(caught.exception.code, "policy_denied")


if __name__ == "__main__":
    unittest.main()
