"""Synthetic-only tests for the hostname-based profile renderer."""
import unittest
from scripts.production_client_profile import render,hostname

IDENT="00000000-0000-4000-8000-000000000001"
HOST="vpn.example.com"

class ProductionProfileTests(unittest.TestCase):
    def test_domain_not_numeric_and_matches_tls(self):
        for mode in ("android","ios"):
            p=render(HOST,443,IDENT,mode=mode)
            out=p["outbounds"][0]
            self.assertEqual(out["server"],HOST)
            self.assertEqual(out["tls"]["server_name"],HOST)
            self.assertFalse(out["tls"]["insecure"])
            self.assertNotIn("certificate",out["tls"])
            self.assertNotIn("certificate_path",out["tls"])
            self.assertEqual(len(p["outbounds"]),1)
            self.assertEqual(p["route"]["final"],out["tag"])
    def test_explicit_bootstrap_not_application_dns_fallback(self):
        p=render(HOST,443,IDENT,mode="ios")
        self.assertEqual(p["outbounds"][0]["domain_resolver"],{"server":"bootstrap","strategy":"ipv4_only"})
        b,t=p["dns"]["servers"]
        self.assertEqual(b["tag"],"bootstrap")
        self.assertEqual(b["type"],"https")
        self.assertTrue(b["tls"]["enabled"])
        self.assertFalse(b["tls"]["insecure"])
        self.assertEqual(t["detour"],"family-stage")
        self.assertEqual(p["dns"]["final"],"through-tunnel")
    def test_private_and_ipv6_routes_rejected(self):
        p=render(HOST,443,IDENT,mode="android")
        self.assertTrue(p["inbounds"][0]["strict_route"])
        self.assertNotIn("strict_route",render(HOST,443,IDENT,mode="ios")["inbounds"][0])
        self.assertIn({"ip_version":6,"action":"reject"},p["route"]["rules"])
        self.assertIn({"ip_is_private":True,"action":"reject"},p["route"]["rules"])
    def test_malformed_and_nonpublic_names_fail(self):
        for name in ("127.0.0.1","8.8.8.8","::1","localhost","my.host.local","x.invalid","VPN.example.com",
                     "-bad.example.com","bad-.example.com","foo..example.com","example.com.","https://example.com",
                     "foo.example.com\\n","x"*64+".com",None,True):
            with self.subTest(name=name),self.assertRaises(ValueError):
                hostname(name)
    def test_malformed_other_fields_fail(self):
        for port,ident,mode in ((0,IDENT,"ios"),(65536,IDENT,"ios"),(True,IDENT,"ios"),
                                (443,"not-an-id","ios"),(443,IDENT,"socks")):
            with self.assertRaises(ValueError):
                render(HOST,port,ident,mode=mode)
    def test_profiles_are_independent_objects(self):
        a=render(HOST,443,IDENT,mode="android")
        a["outbounds"][0]["tls"]["insecure"]=True
        self.assertFalse(render(HOST,443,IDENT,mode="android")["outbounds"][0]["tls"]["insecure"])

if __name__=="__main__":unittest.main()
