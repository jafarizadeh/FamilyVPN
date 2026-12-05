"""Synthetic tests for the inactive independent TEST Shadowsocks candidate."""
import base64
import ipaddress
import unittest
from unittest import mock
from scripts import bynet_shadowsocks_trial as trial

SECRET=base64.b64encode(b"\x01"*16).decode()


class CandidateTests(unittest.TestCase):
    def test_mobile_profiles_only_direct_numeric_authenticated_transport(self):
        for platform in ("android","ios"):
            p=trial.mobile_profile("1.2.3.4",SECRET,platform)
            self.assertEqual(p["outbounds"],[{"type":"shadowsocks","tag":"TEST-shadowsocks",
                "server":"1.2.3.4","server_port":21580,"method":trial.METHOD,"password":SECRET}])
            self.assertEqual(p["dns"]["final"],"dns-tunnel")
            self.assertEqual(p["dns"]["servers"][0]["detour"],"TEST-shadowsocks")
            self.assertEqual(p["route"]["final"],"TEST-shadowsocks")
            self.assertEqual(p["inbounds"][0]["mtu"],1280)
            self.assertIn({"ip_is_private":True,"action":"reject"},p["route"]["rules"])
            self.assertIn({"ip_version":6,"action":"reject"},p["route"]["rules"])

    def test_invalid_inputs(self):
        for addr in ("127.0.0.1","10.0.0.1","192.0.2.1","224.0.0.1","::1","vpn.example.com"):
            with self.subTest(addr=addr),self.assertRaises(ValueError):
                trial.mobile_profile(addr,SECRET,"android")
        for value in ("",None,True,"x"*24,base64.b64encode(b"x"*32).decode()):
            with self.subTest(secret_type=type(value)),self.assertRaises(ValueError):
                trial.mobile_profile("1.2.3.4",value,"ios")
        with self.assertRaises(ValueError):trial.server_config("0.0.0.0",SECRET,"1.2.3.4")
        with self.assertRaises(ValueError):trial.mobile_profile("1.2.3.4",SECRET,"desktop")
        with self.assertRaises(ValueError):trial.trial_firewall_plan("192.168.10.2","1.2.3.4",0,"eth0")
        with self.assertRaises(ValueError):trial.trial_firewall_plan("192.168.10.2","1.2.3.4",1234,'eth0";bad')

    def test_server_management_and_routing(self):
        p=trial.server_config("192.168.10.2",SECRET,"1.2.3.4")
        self.assertEqual(p["inbounds"][0]["port"],21580)
        self.assertEqual(p["inbounds"][0]["listen"],"192.168.10.2")
        self.assertEqual(p["inbounds"][0]["settings"]["network"],"tcp,udp")
        self.assertEqual(p["inbounds"][1]["listen"],"127.0.0.1")
        self.assertEqual(p["inbounds"][1]["port"],21581)
        self.assertEqual(p["api"]["services"],["StatsService"])
        rules=p["routing"]["rules"]
        self.assertEqual(rules[1]["outboundTag"],"block")
        self.assertEqual(rules[2]["ip"],list(trial.DENIED)+["1.2.3.4/32"])
        self.assertEqual(rules[-1]["outboundTag"],"block")
        self.assertEqual(p["log"]["loglevel"],"none")

    def test_separate_firewall_starts_without_egress_lease(self):
        s=trial.trial_firewall_plan("192.168.10.2","1.2.3.4",1234,"eth0")
        self.assertIn("create table inet bynet_test_ss",s)
        self.assertNotIn("flush ruleset",s)
        self.assertNotIn("bynet_wan_guard",s)
        self.assertIn("ready { type ifname; flags timeout; size 1; }",s)
        self.assertNotIn("add element",s)
        self.assertIn("tcp dport 21581 meta skuid != 1234 drop",s)
        self.assertLess(s.index("ip daddr @home drop"),s.index('meta nfproto ipv4 oifname "eth0" oifname @ready'))
        self.assertIn('input iifname "eth0" iifname @ready',s)
        self.assertIn('trial_out oifname "eth0" oifname @ready',s)

    def test_limits_fail_closed(self):
        tick=[0]
        l=trial.Limit(100,10,clock=lambda:tick[0])
        self.assertTrue(l.observe((11,12)))
        self.assertFalse(l.observe((40,60)))
        self.assertEqual(l.reason,"byte_limit")
        self.assertFalse(l.observe((0,0)))
        l=trial.Limit(100,10,clock=lambda:tick[0])
        self.assertTrue(l.observe((11,12)))
        self.assertFalse(l.observe((10,20)))
        self.assertEqual(l.reason,"stats_failure")
        l=trial.Limit(100,10,clock=lambda:tick[0])
        tick[0]=10
        self.assertFalse(l.observe((0,0)))
        self.assertEqual(l.reason,"time_limit")
        for quota,seconds in ((0,1),(1,0),(trial.MAX_BYTES+1,1),(1,trial.MAX_SECONDS+1)):
            with self.assertRaises(ValueError):trial.Limit(quota,seconds)

    def test_stats_parser(self):
        proc=mock.Mock(returncode=0,stdout=b'{"stat":[]}')
        with mock.patch.object(trial.subprocess,"run",return_value=proc):
            self.assertEqual(trial.stats("/synthetic/xray",21581),(0,0))
            proc.stdout=('{"stat":[{"name":"user>>>'+trial.USER+'>>>traffic>>>uplink","value":"12"}]}').encode()
            self.assertEqual(trial.stats("/synthetic/xray",21581),(12,0))
            for bad in (b'{"stat":[{"name":"wrong","value":12}]}',b'{"stat":[{"name":"wrong","value":-1}]}',b'{"stat":{}}'):
                proc.stdout=bad
                with self.assertRaises(ValueError):trial.stats("/synthetic/xray",21581)


if __name__=="__main__":
    unittest.main()
