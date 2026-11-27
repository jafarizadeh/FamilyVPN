"""Pure profile rendering tests with a temporary synthetic CA."""
import copy
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.mobile_client_profile import render, validate_profile

PROFILE = {"address": "192.168.50.1", "port": 18443,
           "id": "00000000-0000-4000-8000-000000000001",
           "serverName": "familyvpn-stage.invalid"}


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        p = Path(cls.tmp.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=FamilyVPN synthetic test CA",
                        "-addext", "basicConstraints=critical,CA:TRUE",
                        "-keyout", str(p/"key"), "-out", str(p/"ca")],
                       check=True, capture_output=True, timeout=20)
        cls.ca = (p/"ca").read_text()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_loopback_and_validated_trust_no_direct_fallback(self):
        p = render(PROFILE, self.ca, mode="socks", socks_port=19999)
        self.assertEqual(p["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(len(p["outbounds"]), 1)
        self.assertEqual(p["route"]["final"], "family-stage")
        self.assertEqual(p["outbounds"][0]["tls"]["certificate"], self.ca.strip())
        self.assertFalse(p["outbounds"][0]["tls"]["insecure"])
        self.assertEqual(p["outbounds"][0]["tls"]["server_name"], PROFILE["serverName"])

    def test_candidate_profiles_have_tun_and_no_direct_outbound(self):
        for mode in ("android", "ios"):
            p = render(PROFILE, self.ca, mode=mode)
            self.assertEqual(p["inbounds"][0]["type"], "tun")
            self.assertTrue(p["inbounds"][0]["auto_route"])
            self.assertEqual(p["dns"]["servers"][0]["detour"], "family-stage")
            self.assertEqual(p["route"]["rules"][0]["action"], "hijack-dns")
            self.assertIn({"ip_version": 6, "action": "reject"}, p["route"]["rules"])
            self.assertIn({"ip_is_private": True, "action": "reject"}, p["route"]["rules"])
            self.assertEqual(len(p["outbounds"]), 1)
            self.assertNotIn("listen", p["inbounds"][0])
        self.assertTrue(render(PROFILE, self.ca, mode="android")["inbounds"][0]["strict_route"])
        self.assertNotIn("strict_route", render(PROFILE, self.ca, mode="ios")["inbounds"][0])

    def test_public_or_invalid_endpoint_rejected(self):
        for addr in ("8.8.8.8", "127.0.0.1", "0.0.0.0", "192.0.2.2", "100.64.0.1", "::1"):
            p = dict(PROFILE, address=addr)
            with self.assertRaisesRegex(ValueError, "^Invalid private stage profile or CA$"):
                validate_profile(p, self.ca)

    def test_credentials_and_extra_fields_rejected(self):
        for p in (dict(PROFILE, id="secret\nline"), dict(PROFILE, id="00000000-0000-1000-8000-000000000001"),
                  dict(PROFILE, port=True), dict(PROFILE, serverName="other.invalid"),
                  dict(PROFILE, extra="unexpected")):
            with self.assertRaisesRegex(ValueError, "^Invalid private stage profile or CA$"):
                validate_profile(p, self.ca)

    def test_malformed_ca_rejected(self):
        for ca in ("", "secret", self.ca*2, "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----"):
            with self.assertRaisesRegex(ValueError, "^Invalid private stage profile or CA$"):
                validate_profile(PROFILE, ca)

    def test_invalid_mode_and_port_rejected(self):
        for args in ({"mode":"socks","socks_port":True}, {"mode":"socks","socks_port":1},
                     {"mode":"unknown"}, {"mode":"ios","socks_port":9999}):
            with self.assertRaises(ValueError):
                render(PROFILE, self.ca, **args)

    def test_renderer_does_not_mutate_source(self):
        p=copy.deepcopy(PROFILE)
        result=render(p,self.ca,mode="ios")
        result["outbounds"][0]["uuid"]="changed"
        self.assertEqual(p,PROFILE)


if __name__ == "__main__":
    unittest.main()
