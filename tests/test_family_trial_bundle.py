"""Synthetic-only tests for a standalone, restricted trial bundle."""
import copy
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts import family_trial_bundle as bundle
from scripts import prepare_external_pilot as pilot
from scripts import private_stage as stage

NEW="00000000-0000-4000-8000-000000000001"
OLD="00000000-0000-4000-8000-000000000002"


class TrialBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=tempfile.TemporaryDirectory()
        path=Path(cls.root.name)
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=FamilyVPN synthetic trial CA","-addext","basicConstraints=critical,CA:TRUE",
                        "-keyout",str(path/"key"),"-out",str(path/"ca")],check=True,capture_output=True,timeout=20)
        cls.ca=(path/"ca").read_text()
    @classmethod
    def tearDownClass(cls):
        cls.root.cleanup()
    def make(self,**changes):
        a={"listen":"192.168.50.1","lan":"192.168.50.0/24","wan":"8.8.4.4",
           "source":"9.9.9.9","uid":12345,"identifier":NEW,"ca":self.ca,
           "platform":"ios","previous_ids":[OLD]}
        a.update(changes)
        return bundle.render(**a)
    def test_device_specific_tun_and_no_direct_fallback(self):
        for mode in ("android","ios"):
            b=self.make(platform=mode)
            p=b["profile"]
            out=p["outbounds"][0]
            self.assertEqual(len(p["outbounds"]),1)
            self.assertEqual(out["server"],b["admission"]["wan"])
            self.assertEqual(out["server_port"],pilot.PORT)
            self.assertEqual(out["uuid"],NEW)
            self.assertEqual(out["tls"]["server_name"],pilot.CERT_NAME)
            self.assertFalse(out["tls"]["insecure"])
            self.assertEqual(out["tls"]["certificate"],self.ca.strip())
            self.assertEqual(p["route"]["final"],out["tag"])
            self.assertIn({"ip_is_private":True,"action":"reject"},p["route"]["rules"])
            self.assertIn({"ip_version":6,"action":"reject"},p["route"]["rules"])
            self.assertNotIn("strict_route",p["inbounds"][0])
            if mode == "android":
                self.assertIs(p["route"]["auto_detect_interface"],True)
            else:
                self.assertNotIn("auto_detect_interface",p["route"])
            self.assertEqual(out["flow"],"")
            self.assertEqual(out["packet_encoding"],"xudp")
            self.assertNotIn("network",out)
            dns=p["dns"]["servers"][0]
            self.assertEqual((dns["type"],dns["detour"]),("https",out["tag"]))
            self.assertFalse(dns["tls"]["insecure"])
            rules=p["route"]["rules"]
            resolve=next(i for i,r in enumerate(rules) if r["action"]=="resolve")
            private=next(i for i,r in enumerate(rules) if r.get("ip_is_private"))
            self.assertLess(resolve,private)
            self.assertIn({"ip_cidr":[b["admission"]["wan"]+"/32"],"action":"reject"},rules)
            self.assertEqual(b["config"]["inbounds"][0]["settings"]["clients"],[{"id":NEW}])
            self.assertNotIn(OLD,str(b))
    def test_exact_source_and_runtime_restrictions(self):
        b=self.make()
        policy,blocked=pilot.make_policy("192.168.50.1","8.8.4.4","9.9.9.9",12345)
        self.assertEqual(b["isolation"],policy)
        self.assertIn("ip saddr 9.9.9.9 counter accept",policy)
        self.assertIn("tcp dport 18444 counter drop",policy)
        self.assertEqual(b["config"]["routing"]["rules"][0]["ip"],blocked+["::/0"])
        self.assertEqual((b["firewall_unit"],b["service_unit"]),pilot.render_units(blocked))
        self.assertIn("RuntimeMaxSec=20min",b["service_unit"])
        self.assertIn("Restart=no",b["service_unit"])
        self.assertIn("ConditionPathExists=",b["service_unit"])
        self.assertNotIn("[Install]",b["service_unit"])
    def test_source_change_changes_policy_not_client_profile(self):
        a,b=self.make(),self.make(source="8.8.8.8")
        self.assertNotEqual(a["isolation"],b["isolation"])
        self.assertEqual(a["profile"],b["profile"])
        self.assertEqual(a["config"],b["config"])
    def test_wan_change_updates_both_endpoint_and_denial(self):
        a,b=self.make(),self.make(wan="8.8.8.8")
        self.assertNotEqual(a["profile"]["outbounds"][0]["server"],b["profile"]["outbounds"][0]["server"])
        self.assertIn("8.8.8.8/32",b["config"]["routing"]["rules"][0]["ip"])
        self.assertNotIn("8.8.4.4/32",b["config"]["routing"]["rules"][0]["ip"])
    def test_reject_unsafe_or_reused_values(self):
        for changes in ({"identifier":OLD},{"identifier":"not-uuid"},{"identifier":"00000000-0000-4000-0000-000000000001"},
                        {"previous_ids":[NEW]},{"previous_ids":"bad"},{"previous_ids":[None]},
                        {"platform":"socks"},{"platform":None},{"ca":"not a CA"},{"source":"10.0.0.1"},
                        {"source":"8.8.4.4"},{"wan":"127.0.0.1"},{"uid":0},{"uid":True},
                        {"listen":"192.168.50.0"}):
            with self.subTest(changes=list(changes)):
                with self.assertRaises((ValueError,RuntimeError)):
                    self.make(**changes)
    def test_no_object_sharing(self):
        a=self.make()
        a["config"]["inbounds"][0]["settings"]["clients"].clear()
        a["profile"]["outbounds"][0]["tls"]["insecure"]=True
        b=self.make()
        self.assertEqual(b["config"]["inbounds"][0]["settings"]["clients"],[{"id":NEW}])
        self.assertFalse(b["profile"]["outbounds"][0]["tls"]["insecure"])


if __name__=="__main__":unittest.main()
