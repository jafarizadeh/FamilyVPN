"""Offline restricted-pilot policy and profile tests."""
import copy
import unittest
import ipaddress
from scripts import prepare_external_pilot as pilot
from scripts import private_stage as stage

class PilotTests(unittest.TestCase):
    def test_distinct_public_endpoints_and_private_bind(self):
        a,l,w,m=pilot.validate_endpoints("192.168.50.1","192.168.50.0/24","8.8.4.4","9.9.9.9")
        self.assertEqual(str(a),"192.168.50.1")
        self.assertNotEqual(w,m)
        for bad in ("127.0.0.1","10.0.0.1","224.0.0.1","192.0.2.1","::1","8.8.4.4"):
            with self.assertRaises(ValueError):
                pilot.validate_endpoints("192.168.50.1","192.168.50.0/24","8.8.4.4",bad)
    def test_source_only_ingress_and_egress_limits(self):
        rules,blocked=pilot.make_policy("192.168.50.1","8.8.4.4","9.9.9.9",12345)
        self.assertIn('ip saddr 9.9.9.9 counter accept',rules)
        self.assertIn('tcp dport 18444 counter drop',rules)
        self.assertIn('oifname != "eth0" counter reject',rules)
        self.assertIn('meta nfproto ipv6 counter reject',rules)
        self.assertIn("8.8.4.4/32",blocked)
        with self.assertRaises(ValueError):pilot.make_policy("192.168.50.1","8.8.4.4","9.9.9.9",0)
    def test_units_no_boot_enable_or_automatic_restart(self):
        _,blocked=pilot.make_policy("192.168.50.1","8.8.4.4","9.9.9.9",12345)
        firewall,service=pilot.render_units(blocked)
        self.assertIn("RuntimeMaxSec=20min",service)
        self.assertIn("ConditionPathExists=",service)
        self.assertIn("Restart=no",service)
        self.assertIn("IPAddressDeny=",service)
        self.assertIn("RestrictNetworkInterfaces=eth0",service)
        self.assertNotIn("ExecStop=",firewall)
        self.assertNotIn("[Install]",service+firewall)
    def test_phone_new_endpoint_and_identity_keeps_tls(self):
        original={"outbounds":[{"type":"vless","tag":"test","server":"192.168.50.1",
                 "server_port":18443,"uuid":"00000000-0000-4000-8000-000000000001",
                 "tls":{"enabled":True,"insecure":False,"server_name":stage.CERT_NAME,
                        "certificate":"synthetic"}}],"route":{"final":"test"}}
        saved=copy.deepcopy(original)
        new=pilot.render_phone(original,"8.8.4.4","00000000-0000-4000-8000-000000000002","new-synthetic-CA")
        self.assertEqual(original,saved)
        self.assertEqual(new["outbounds"][0]["server_port"],18444)
        self.assertFalse(new["outbounds"][0]["tls"]["insecure"])
        self.assertEqual(new["outbounds"][0]["tls"]["certificate"],"new-synthetic-CA")
        self.assertEqual(new["outbounds"][0]["tls"]["server_name"],pilot.CERT_NAME)
        self.assertNotEqual(new["outbounds"][0]["uuid"],saved["outbounds"][0]["uuid"])
if __name__=="__main__":unittest.main()
