"""Synthetic-only explicit authenticated roaming policy and canonical checks."""
import copy
import ipaddress
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest import mock

from scripts import prepare_external_pilot as pilot
from scripts import family_trial_bundle as bundle
from scripts import family_trial_session as session
from scripts import pilot_runtime as runtime
import test_pilot_runtime as legacy_tests

ADDR=ipaddress.IPv4Address("192.168.50.1")
WAN=ipaddress.IPv4Address("8.8.4.4")
SOURCE=ipaddress.IPv4Address("9.9.9.9")
UID=12345
DIR="/usr/local/lib/familyvpn-ops/release-0123456789abcdef"
IDENT="00000000-0000-4000-8000-000000000001"
OLD="00000000-0000-4000-8000-000000000002"
DENIED=["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
        "169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
        "192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24",
        "224.0.0.0/4","240.0.0.0/4","192.88.99.0/24","8.8.4.4/32"]


def nft_roaming():
    # Build the ingress independently; retain the independently defined
    # outbound fixture shared with the existing isolation regression suite.
    sample=legacy_tests.nft_sample()
    m,p,meta=runtime.audit.match,runtime.audit.payload,runtime.audit.meta
    source_set=[{"prefix":{"addr":str(n.network_address),"len":n.prefixlen}}
                for n in map(ipaddress.IPv4Network,reversed(DENIED))]
    source_set.remove({"prefix":{"addr":"8.8.4.4","len":32}})
    source_set.append("8.8.4.4")
    count={"counter":None}
    incoming=[
        [m(p("ip","daddr"),str(ADDR)),m(p("tcp","dport"),18444),m(meta("iifname"),"eth0"),
         m(p("ip","saddr"),{"set":source_set}),count,{"drop":None}],
        [m(p("ip","daddr"),str(ADDR)),m(p("tcp","dport"),18444),m(meta("iifname"),"eth0"),
         count,{"accept":None}],
        [m(p("tcp","dport"),18444),count,{"drop":None}]]
    sample["nftables"]=[row for row in sample["nftables"]
                        if not ("rule" in row and row["rule"]["chain"]=="input")]
    rows=[{"rule":{"family":"inet","table":pilot.TABLE,"chain":"input","expr":expr,"handle":100+i}}
          for i,expr in enumerate(incoming)]
    sample["nftables"][4:4]=rows
    return sample


class RoamingPolicyTests(unittest.TestCase):
    def expected(self):
        return runtime.expected_policy(ADDR,WAN,None,UID,access_policy=pilot.ACCESS_PUBLIC_IPV4)

    def test_explicit_mode_changes_only_ingress_and_keeps_all_outbound_denial(self):
        legacy,old_blocked=pilot.make_policy(ADDR,WAN,SOURCE,UID)
        roaming,new_blocked=pilot.make_policy(ADDR,WAN,None,UID,access_policy=pilot.ACCESS_PUBLIC_IPV4)
        self.assertEqual(old_blocked,new_blocked)
        self.assertEqual(legacy.split("    chain output {",1)[1],roaming.split("    chain output {",1)[1])
        self.assertIn("ip saddr 9.9.9.9 counter accept",legacy)
        self.assertNotIn("ip saddr 9.9.9.9 counter accept",roaming)
        self.assertEqual(self.expected()["output"],runtime.expected_policy(ADDR,WAN,SOURCE,UID)["output"])
        with self.assertRaises((ValueError,RuntimeError)):pilot.make_policy(ADDR,WAN,None,UID)
        with self.assertRaises((ValueError,RuntimeError)):
            pilot.make_policy(ADDR,WAN,SOURCE,UID,access_policy=pilot.ACCESS_PUBLIC_IPV4)

    def test_non_global_and_home_sources_are_denied_without_carrier_ranges(self):
        nets=list(map(ipaddress.IPv4Network,pilot.roaming_source_deny(WAN)))
        forbidden=["0.0.0.1","10.0.0.1","100.64.0.1","100.127.255.254","127.0.0.1",
                   "169.254.1.1","172.16.0.1","172.31.255.254","192.0.0.8","192.0.2.1",
                   "192.88.99.2","192.168.240.1","198.18.0.1","198.51.100.1","203.0.113.1",
                   "224.0.0.1","240.0.0.1","255.255.255.255",str(WAN)]
        for address in forbidden:
            with self.subTest(address=address):
                self.assertTrue(any(ipaddress.IPv4Address(address) in n for n in nets))
        for address in ("1.0.0.1","8.8.8.8","9.9.9.9","80.0.0.1"):
            with self.subTest(public=address):
                self.assertFalse(any(ipaddress.IPv4Address(address) in n for n in nets))

    def test_independent_live_fixture_matches_and_source_set_order_normalizes(self):
        sample=nft_roaming();saved=copy.deepcopy(sample)
        self.assertEqual(runtime.normalized_live_policy(sample),self.expected())
        self.assertEqual(sample,saved)
        values=sample["nftables"][4]["rule"]["expr"][3]["match"]["right"]["set"]
        values.remove({"prefix":{"addr":"10.0.0.0","len":8}})
        values.extend(["10.0.0.0/9","10.128.0.0/9"])
        values.reverse()
        self.assertEqual(runtime.normalized_live_policy(sample),self.expected())

    def test_missing_source_denial_or_wrong_interface_destination_port_is_detected(self):
        changes=[
            lambda rows:rows.pop(4),
            lambda rows:rows[5]["rule"]["expr"].pop(0),
            lambda rows:rows[5]["rule"]["expr"][2]["match"].update(right="wlan0"),
            lambda rows:rows[5]["rule"]["expr"][1]["match"].update(right=443),
            lambda rows:rows[6]["rule"]["expr"].__setitem__(-1,{"accept":None}),
            lambda rows:rows[4]["rule"]["expr"][3]["match"]["right"]["set"].pop(),
        ]
        for change in changes:
            sample=nft_roaming();change(sample["nftables"])
            self.assertNotEqual(runtime.normalized_live_policy(sample),self.expected())

    def test_accept_before_private_source_drop_is_rejected(self):
        sample=nft_roaming()
        sample["nftables"][4],sample["nftables"][5]=sample["nftables"][5],sample["nftables"][4]
        self.assertNotEqual(runtime.normalized_live_policy(sample),self.expected())

    def test_v4_fingerprint_includes_managed_guard(self):
        root=Path("/synthetic/root")
        with mock.patch.object(pilot,"protected",side_effect=lambda path,mode:
                b"familyvpn-pilot-prepared-v4\n" if path.name=="marker" else path.name.encode()):
            self.assertIn(pilot.GUARD,session.unit_names(root))


class ReturnRouteTests(unittest.TestCase):
    def test_roaming_validates_preferred_default_and_known_probe_without_phone_ip(self):
        replies=[
            json.dumps([{"dst":"default","dev":"eth0","metric":100},
                        {"dst":"default","dev":"wlan0","metric":600}]),
            json.dumps([{"dev":"eth0","prefsrc":str(ADDR)}])]
        with mock.patch.object(runtime,"cmd",side_effect=replies) as cmd:
            runtime.check_return_route(ADDR,None,access_policy=pilot.ACCESS_PUBLIC_IPV4)
        self.assertEqual(cmd.call_args_list,[
            mock.call("ip","-j","-4","route","show","default"),
            mock.call("ip","-j","-4","route","get","1.1.1.1")])

    def test_wrong_or_ambiguous_default_and_wrong_probe_route_fail(self):
        bad_defaults=[
            [],
            [{"dst":"default","dev":"wlan0","metric":1}],
            [{"dst":"default","dev":"eth0","metric":100},
             {"dst":"default","dev":"wlan0","metric":100}],
            [{"dst":"default","dev":"eth0","metric":True}],
            [{"dst":"default","type":"blackhole","metric":0}],
        ]
        for defaults in bad_defaults:
            with self.subTest(defaults=defaults),mock.patch.object(runtime,"cmd",return_value=json.dumps(defaults)):
                with self.assertRaises(RuntimeError):
                    runtime.check_return_route(ADDR,None,access_policy=pilot.ACCESS_PUBLIC_IPV4)
        with mock.patch.object(runtime,"cmd",side_effect=[
                json.dumps([{"dst":"default","dev":"eth0"}]),
                json.dumps([{"dev":"wlan0","prefsrc":str(ADDR)}])]):
            with self.assertRaises(RuntimeError):
                runtime.check_return_route(ADDR,None,access_policy=pilot.ACCESS_PUBLIC_IPV4)

    def test_legacy_return_route_stays_source_specific(self):
        with mock.patch.object(runtime,"cmd",return_value=json.dumps([{"dev":"eth0","prefsrc":str(ADDR)}])) as cmd:
            runtime.check_return_route(ADDR,SOURCE)
        cmd.assert_called_once_with("ip","-j","-4","route","get",str(SOURCE))


class RoamingBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        path=Path(cls.temp.name)
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=ByNet synthetic roaming CA","-addext","basicConstraints=critical,CA:TRUE",
                        "-keyout",str(path/"key"),"-out",str(path/"ca")],capture_output=True,check=True)
        cls.ca=(path/"ca").read_text()
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def make(self,**changes):
        args=dict(listen=str(ADDR),lan="192.168.50.0/24",wan=str(WAN),source=str(SOURCE),
                  uid=UID,identifier=IDENT,ca=self.ca,platform="ios",previous_ids=[OLD],
                  runtime_seconds=604800,runtime_dir=DIR)
        args.update(changes)
        return bundle.render(**args)

    def test_profile_uuid_ca_server_config_and_runtime_are_identical_across_access_policy(self):
        old=self.make()
        new=self.make(source=None,access_policy=pilot.ACCESS_PUBLIC_IPV4)
        for key in ("profile","config","service_unit","firewall_unit","support_units"):
            self.assertEqual(old[key],new[key],key)
        self.assertEqual(new["admission"]["access_policy"],pilot.ACCESS_PUBLIC_IPV4)
        self.assertNotIn("source",new["admission"])
        self.assertNotIn("access_policy",old["admission"])
        self.assertNotEqual(old["isolation"],new["isolation"])
        self.assertEqual(new["profile"]["outbounds"][0]["uuid"],IDENT)
        self.assertFalse(new["profile"]["outbounds"][0]["tls"]["insecure"])

    def test_roaming_cannot_be_implicit_or_hide_a_fixed_source(self):
        for changes in ({"source":None},
                        {"access_policy":pilot.ACCESS_PUBLIC_IPV4},
                        {"source":None,"access_policy":pilot.ACCESS_PUBLIC_IPV4,"runtime_seconds":1200},
                        {"access_policy":"any"}):
            with self.subTest(changes=list(changes)),self.assertRaises((ValueError,RuntimeError)):
                self.make(**changes)


class CanonicalRoamingCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):legacy_tests.CanonicalFreshCheckTests.setUpClass()
    @classmethod
    def tearDownClass(cls):legacy_tests.CanonicalFreshCheckTests.tearDownClass()

    def setUp(self):
        base=legacy_tests.CanonicalFreshCheckTests("test_check_accepts_current_fresh_profile_and_inactive_stage_baseline")
        self.base=base;base.setUp();self.addCleanup(base.doCleanups)
        base.fresh=bundle.render(str(ADDR),"192.168.50.0/24",str(WAN),None,UID,IDENT,base.ca,
            platform="ios",previous_ids=[OLD],runtime_seconds=604800,runtime_dir=DIR,
            access_policy=pilot.ACCESS_PUBLIC_IPV4)
        base.profile=copy.deepcopy(base.fresh["profile"])
        old_protected=pilot.protected.side_effect
        def protected(path,mode):
            if path==pilot.BASE/"marker":return b"familyvpn-pilot-prepared-v4\n"
            if path==pilot.UNIT/pilot.GUARD:return base.fresh["support_units"][pilot.GUARD].encode()
            return old_protected(path,mode)
        base.patch("scripts.prepare_external_pilot.protected",side_effect=protected)
        base.patch("scripts.pilot_runtime.trusted_runtime_directory")
        base.patch("scripts.family_trial_session.remaining_runtime",return_value=604800)
        old_properties=runtime.properties.side_effect
        def properties(unit,*keys):
            if unit==pilot.GUARD:
                values={"FragmentPath":str(pilot.UNIT/pilot.GUARD),"DropInPaths":"",
                        "LoadState":"loaded","NeedDaemonReload":"no","UnitFileState":"disabled",
                        "User":"","Group":"","Restart":"on-failure"}
            else:
                values=old_properties(unit,*keys)
                if unit==pilot.SERVICE:
                    updates={"Restart":"on-failure","RuntimeMaxUSec":"1w","UnitFileState":"disabled",
                             "Requires":pilot.FIREWALL+" "+pilot.GUARD,"BindsTo":pilot.FIREWALL+" "+pilot.GUARD}
                    values.update({k:v for k,v in updates.items() if k in keys})
            return {k:values[k] for k in keys}
        base.patch("scripts.pilot_runtime.properties",side_effect=properties)
        old_cmd=runtime.cmd.side_effect
        def cmd(*args,**kw):
            if args[:5]==("ip","-j","-4","route","show"):
                base.commands.append(args)
                return json.dumps([{"dst":"default","dev":"eth0","metric":100},
                                   {"dst":"default","dev":"wlan0","metric":600}])
            if args[0]=="nft":
                base.commands.append(args);return json.dumps(nft_roaming())
            return old_cmd(*args,**kw)
        base.patch("scripts.pilot_runtime.cmd",side_effect=cmd)

    def test_actual_canonical_runtime_check_accepts_v4_without_phone_source(self):
        addr,account=runtime.check()
        self.assertEqual(addr,ADDR);self.assertIs(account,self.base.account)
        self.assertIn(("ip","-j","-4","route","get","1.1.1.1"),self.base.commands)
        self.assertNotIn(("ip","-j","-4","route","get",str(SOURCE)),self.base.commands)
        self.base.claim.assert_not_called()

    def test_ambiguous_schema_or_implicit_widening_is_rejected(self):
        initial=copy.deepcopy(self.base.fresh["admission"])
        for change in (
                lambda a:a.update(source=str(SOURCE)),
                lambda a:a.pop("access_policy"),
                lambda a:a.update(access_policy=pilot.ACCESS_SINGLE_IPV4),
                lambda a:a.update(runtime_seconds=1200)):
            self.base.fresh["admission"]=copy.deepcopy(initial)
            change(self.base.fresh["admission"])
            with self.assertRaises((ValueError,RuntimeError)):runtime.check()
        self.base.claim.assert_not_called()

    def test_changed_tls_authentication_still_rejected(self):
        self.base.profile["outbounds"][0]["tls"]["insecure"]=True
        with self.assertRaisesRegex(RuntimeError,"Independent trial materials differ"):runtime.check()
        self.base.claim.assert_not_called()


if __name__=="__main__":unittest.main()
