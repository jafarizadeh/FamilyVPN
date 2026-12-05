"""Synthetic-only validation of the four external client profile variants.

Public-shaped addresses are inert inputs; no socket or network test is made.
"""
import base64
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts import external_client_profile as client

IDENT = "00000000-0000-4000-8000-000000000001"
KEY = base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("=")


class ExternalClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.TemporaryDirectory()
        path = Path(cls.root.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=ByNet synthetic CA", "-addext", "basicConstraints=critical,CA:TRUE",
                        "-keyout", str(path / "key"), "-out", str(path / "ca")],
                       check=True, capture_output=True, timeout=20)
        cls.ca = (path / "ca").read_text()

    @classmethod
    def tearDownClass(cls):
        cls.root.cleanup()

    def tls(self, **changes):
        args = dict(endpoint="8.8.4.4", port=18444, identifier=IDENT, ca_pem=self.ca,
                    server_name="familyvpn-pilot.invalid", mode="ios")
        args.update(changes)
        return client.render_tls(**args)

    def reality(self, **changes):
        args = dict(endpoint="8.8.4.4", port=443, identifier=IDENT,
                    server_name="www.example.org", public_key=KEY,
                    short_id="0123456789abcdef", mode="ios")
        args.update(changes)
        return client.render_reality(**args)

    def test_mobile_variants_capture_both_families_without_route_exclusions(self):
        for render in (self.tls, self.reality):
            for mode in ("ios", "android"):
                with self.subTest(protocol=render.__name__, mode=mode):
                    inbound = render(mode=mode)["inbounds"][0]
                    self.assertEqual(inbound["type"], "tun")
                    self.assertTrue(inbound["auto_route"])
                    self.assertEqual(len(inbound["address"]), 2)
                    self.assertTrue(any(":" in value for value in inbound["address"]))
                    self.assertNotIn("strict_route", inbound)
                    self.assertNotIn("route_exclude_address", inbound)

    def test_android_socket_protection_is_the_only_mobile_profile_difference(self):
        for render in (self.tls, self.reality):
            with self.subTest(protocol=render.__name__):
                ios = render(mode="ios")
                android = render(mode="android")
                self.assertIs(android["route"].pop("auto_detect_interface"), True)
                self.assertNotIn("auto_detect_interface", ios["route"])
                self.assertNotIn("auto_detect_interface", render(mode="lab")["route"])
                # Preserve all credentials, tunnel routing, DNS and field ordering.
                self.assertEqual(json.dumps(android), json.dumps(ios))

    def test_tls_and_reality_have_independent_authentication_contracts(self):
        tls, reality = self.tls()["outbounds"][0], self.reality()["outbounds"][0]
        self.assertEqual(tls["flow"], "")
        self.assertEqual(tls["tls"]["certificate"], self.ca.strip())
        self.assertNotIn("reality", tls["tls"])
        self.assertNotIn("utls", tls["tls"])
        self.assertEqual(reality["flow"], "xtls-rprx-vision")
        self.assertEqual(reality["tls"]["reality"]["public_key"], KEY)
        self.assertTrue(reality["tls"]["utls"]["enabled"])
        self.assertNotIn("certificate", reality["tls"])
        for outbound in (tls, reality):
            self.assertTrue(outbound["tls"]["enabled"])
            self.assertFalse(outbound["tls"]["insecure"])
            self.assertEqual(outbound["packet_encoding"], "xudp")
            self.assertNotIn("network", outbound)
            self.assertNotIn("transport", outbound)
            self.assertNotIn("private_key", str(outbound))

    def test_all_variants_route_dns_inside_tunnel_and_block_private_after_resolution(self):
        for render in (self.tls, self.reality):
            for mode in ("ios", "android", "lab"):
                profile = render(mode=mode)
                self.assertEqual(len(profile["outbounds"]), 1)
                tunnel = profile["outbounds"][0]["tag"]
                self.assertEqual(profile["route"]["final"], tunnel)
                dns = profile["dns"]["servers"]
                self.assertEqual(len(dns), 1)
                self.assertEqual(dns[0]["type"], "https")
                self.assertEqual(dns[0]["detour"], tunnel)
                self.assertFalse(dns[0]["tls"]["insecure"])
                self.assertEqual(profile["dns"]["strategy"], "ipv4_only")
                rules = profile["route"]["rules"]
                self.assertEqual(rules[0], {"port": 53, "action": "hijack-dns"})
                self.assertIn({"ip_version": 6, "action": "reject"}, rules)
                resolver = next(i for i, rule in enumerate(rules) if rule["action"] == "resolve")
                private = next(i for i, rule in enumerate(rules) if rule.get("ip_is_private"))
                wan = next(i for i, rule in enumerate(rules) if "ip_cidr" in rule)
                self.assertLess(resolver, private)
                self.assertLess(resolver, wan)
                self.assertEqual(rules[resolver]["server"], profile["dns"]["final"])
                self.assertEqual(rules[resolver]["strategy"], "ipv4_only")
                self.assertEqual(rules[wan], {"ip_cidr": ["8.8.4.4/32"], "action": "reject"})

    def test_lab_variants_expose_only_explicit_loopback_listener(self):
        for render in (self.tls, self.reality):
            inbound = render(mode="lab")["inbounds"][0]
            self.assertEqual((inbound["type"], inbound["listen"], inbound["listen_port"]),
                             ("mixed", "127.0.0.1", 1080))
            self.assertEqual(render(mode="lab", lab_port=18080)["inbounds"][0]["listen_port"], 18080)
            for args in ({"mode": "bad"}, {"mode": "ios", "lab_port": 1080},
                         {"mode": "lab", "lab_port": 80}, {"mode": "lab", "lab_port": True}):
                with self.assertRaises(ValueError):
                    render(**args)

    def test_invalid_endpoint_identity_name_and_port_are_rejected(self):
        for changes in ({"endpoint": "192.168.50.213"}, {"endpoint": "127.0.0.1"},
                        {"endpoint": "224.0.0.1"}, {"endpoint": "::1"}, {"endpoint": None},
                        {"port": True}, {"port": "18444"}, {"port": 0}, {"port": 65536},
                        {"identifier": "bad"}, {"identifier": "00000000-0000-4000-0000-000000000001"},
                        {"server_name": "bad name"}, {"server_name": "8.8.4.4"},
                        {"server_name": ""}, {"server_name": None}):
            for render in (self.tls, self.reality):
                with self.subTest(fields=list(changes), protocol=render.__name__):
                    with self.assertRaises(ValueError):
                        render(**changes)

    def test_invalid_trust_anchor_or_reality_parameters_are_rejected(self):
        for ca in ("invalid", self.ca + self.ca, self.ca + "\nPRIVATE KEY", None):
            with self.assertRaises(ValueError):
                self.tls(ca_pem=ca)
        for changes in ({"public_key": "A" * 43}, {"public_key": KEY + "="},
                        {"public_key": "bad"}, {"public_key": None},
                        {"short_id": ""}, {"short_id": "a"}, {"short_id": "zz"},
                        {"short_id": "01" * 9}, {"short_id": None}):
            with self.assertRaises(ValueError):
                self.reality(**changes)

    def test_wan_change_updates_denial_and_outputs_are_independent(self):
        for render in (self.tls, self.reality):
            first, saved = render(), copy.deepcopy(render())
            changed = render(endpoint="8.8.8.8")
            self.assertEqual(changed["outbounds"][0]["server"], "8.8.8.8")
            self.assertIn({"ip_cidr": ["8.8.8.8/32"], "action": "reject"}, changed["route"]["rules"])
            first["dns"]["servers"][0]["detour"] = "direct"
            first["outbounds"][0]["tls"]["insecure"] = True
            first["route"]["rules"].clear()
            self.assertEqual(render(), saved)


if __name__ == "__main__":
    unittest.main()
