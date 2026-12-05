"""Synthetic tests for the separate one-use Shadowsocks TEST gate."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from scripts import bynet_shadowsocks_gate as g

BOOT="00000000-0000-0000-0000-000000000001"
NOW=100000
CFG=dict(uid=23456,interface="eth0",hostname="vpn.example.com",initial_home="1.2.3.4",
         source_bind="10.77.0.1",
         policy=dict(ucg_isolation_separately_verified_primary=True,lease_ms=180000,refresh_ms=60000))


def fixture(expires=100,age=10000):
    cfg=copy.deepcopy(CFG)
    state=g.boundary.initialize_state(cfg,BOOT,NOW-age)
    obj=g.boundary.expected_structure(cfg)
    obj[1]["set"]["elem"]=list(state["history"])
    obj[2]["set"]["elem"]=[{"elem":{"val":"eth0","timeout":179,"expires":expires}}]
    return cfg,state,{"nftables":obj}


class GateTests(unittest.TestCase):
    def lease(self,cfg,state,obj,boot=BOOT,now=NOW,uid=23456):
        return g.source_lease(cfg,state,g.boundary.encode(obj),boot,now,uid)

    def test_short_lease_capped_by_source_deadline(self):
        cfg,state,obj=fixture()
        _,lease,deadline=self.lease(cfg,state,obj)
        self.assertEqual(lease,3000)
        self.assertEqual(deadline,NOW+99000)
        cfg,state,obj=fixture(expires=4)
        _,lease,deadline=self.lease(cfg,state,obj)
        self.assertEqual(lease,1500)
        self.assertEqual(deadline,NOW+3000)

    def test_no_ready_wrong_scope_or_reboot_rejected(self):
        for mutation in ("closed","expired","foreign","boot","exhausted","history","stale","future","wrong_rule"):
            cfg,state,obj=fixture()
            boot=BOOT;uid=23456;now=NOW
            if mutation=="closed":obj["nftables"][2]["set"]["elem"]=[]
            elif mutation=="expired":obj["nftables"][2]["set"]["elem"][0]["elem"]["expires"]=1
            elif mutation=="foreign":uid+=1
            elif mutation=="boot":boot="00000000-0000-0000-0000-000000000002"
            elif mutation=="exhausted":state["exhausted"]=True
            elif mutation=="history":state["history"].append("1.2.3.5")
            elif mutation=="stale":now+=180000
            elif mutation=="future":now=state["watermark_ms"]-1
            elif mutation=="wrong_rule":obj["nftables"][-1]["rule"]["expr"]=[{"accept":None}]
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                self.lease(cfg,state,obj,boot,now,uid)

    def test_snapshot_normalization_preserves_home_and_rule_order(self):
        table={"nftables":[{"table":{"family":"inet","name":g.TABLE,"handle":1}},
          {"set":{"family":"inet","table":g.TABLE,"name":"home","type":"ipv4_addr","elem":["1.2.3.4"]}},
          {"set":{"family":"inet","table":g.TABLE,"name":"ready","type":"ifname","flags":["timeout"]}},
          {"rule":{"family":"inet","table":g.TABLE,"chain":"output","expr":[{"drop":None}]}}]}
        raw=lambda:json.dumps(table).encode()
        before=g.table_structure(raw())
        table["nftables"][2]["set"]["elem"]=[{"elem":{"val":"eth0","timeout":3,"expires":2}}]
        self.assertEqual(g.table_structure(raw()),before)
        table["nftables"][1]["set"]["elem"].append("1.2.3.5")
        self.assertNotEqual(g.table_structure(raw()),before)
        table["nftables"][0]["table"]["name"]="foreign"
        with self.assertRaises(ValueError):g.table_structure(raw())

    def test_delayed_update_fails_before_nft_write(self):
        gate=g.Gate("10.77.0.1","1.2.3.4",1234,"eth0")
        with mock.patch.object(gate,"verify"),mock.patch.object(gate,"verify_ready"),mock.patch.object(g.wan_executor,"clock",return_value=NOW),mock.patch.object(g.wan_executor,"nft_apply") as apply:
            with self.assertRaises(ValueError):gate.refresh(3000,NOW+1000)
            apply.assert_not_called()
            gate.refresh(3000,NOW+2500)
            self.assertEqual(apply.call_args.kwargs["lease_ms"],1500)
            self.assertEqual(apply.call_args.kwargs["deadline"],NOW+2500)
            self.assertIn("timeout 1500ms",apply.call_args.args[0])

    def test_changed_table_not_removed(self):
        gate=g.Gate("10.77.0.1","1.2.3.4",1234,"eth0")
        gate.owned=True;gate.expected="original"
        with mock.patch.object(gate,"read",return_value=b'{"nftables":[]}'),mock.patch.object(gate,"apply") as apply:
            with self.assertRaises(ValueError):gate.remove()
            apply.assert_not_called()

    def test_long_trial_policy_and_time_bounds(self):
        self.assertEqual(g.MAX_BYTES,100_000_000_000)
        self.assertEqual(g.MAX_SECONDS,30*86400)
        elapsed=[10.0];wall=[1_000_000.0]
        limit=g.Limit(clock=lambda:elapsed[0])
        progress=g.Progress(Path("/synthetic/status.json"),limit,int(wall[0]),g.MAX_SECONDS,clock=lambda:wall[0])
        self.assertEqual(progress.expires_at,1_000_000+30*86400)
        self.assertFalse(progress.expired())
        self.assertTrue(limit.observe((50_000_000_000,49_999_999_999)))
        self.assertFalse(limit.observe((50_000_000_000,50_000_000_000)))
        self.assertEqual(limit.reason,"byte_limit")
        self.assertTrue(limit.capture((50_000_000_001,50_000_000_000)))
        self.assertFalse(limit.capture((0,0)))
        self.assertFalse(limit.observe(limit.last))
        # Wall rollback cannot extend the elapsed deadline.
        wall[0]-=86400
        elapsed[0]+=30*86400
        self.assertTrue(progress.expired())
        # Wall-clock expiry also closes when elapsed time is shorter.
        elapsed[0]=10.0
        wall[0]=progress.expires_at
        self.assertTrue(progress.expired())

    def test_source_pause_resume_same_scope_only(self):
        gate=mock.Mock()
        with mock.patch.object(g.wan_executor,"clock",return_value=NOW):
            self.assertTrue(g.refresh_source(gate,CFG,reader=lambda:(CFG,3000,NOW+9000)))
            gate.refresh.assert_called_once_with(3000,NOW+9000)
            gate.reset_mock()
            def unavailable():raise ValueError("synthetic unavailable")
            self.assertFalse(g.refresh_source(gate,CFG,reader=unavailable))
            gate.close.assert_called_once();gate.refresh.assert_not_called()
            gate.reset_mock()
            self.assertFalse(g.refresh_source(gate,CFG,reader=lambda:({**CFG,"initial_home":"1.2.3.5"},3000,NOW+9000)))
            gate.close.assert_called_once();gate.refresh.assert_not_called()
            gate.reset_mock()
            self.assertTrue(g.refresh_source(gate,CFG,reader=lambda:(CFG,3000,NOW+9000),cutoff=lambda:NOW+3000))
            gate.refresh.assert_called_once_with(3000,NOW+3000)
            gate.reset_mock()
            self.assertFalse(g.refresh_source(gate,CFG,reader=lambda:(CFG,3000,NOW+9000),cutoff=lambda:NOW+2000))
            gate.close.assert_called_once();gate.refresh.assert_not_called()
            gate.reset_mock()
            gate.refresh.side_effect=ValueError("synthetic modified table")
            with self.assertRaises(ValueError):
                g.refresh_source(gate,CFG,reader=lambda:(CFG,3000,NOW+9000))

    def test_checkpoint_retains_monotonic_usage_and_terminal_state(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"status.json"
            elapsed=[10.0];wall=[1000000.0]
            limit=g.Limit(clock=lambda:elapsed[0])
            prog=g.Progress(path,limit,int(wall[0]),g.MAX_SECONDS,clock=lambda:wall[0])
            # Synthetic tests do not require root ownership; test serialization
            # and atomic replacement separately from live file validation.
            def write(path,value):
                with path.open("x") as f:json.dump(value,f)
                path.chmod(0o600)
            def read(path):return json.loads(path.read_text())
            with mock.patch.object(g,"write_new",side_effect=write),mock.patch.object(g,"read_private",side_effect=read):
                prog.save("starting")
                self.assertEqual(read(path)["status"],"starting")
                self.assertFalse(prog.due())
                elapsed[0]+=31
                self.assertTrue(prog.due())
                self.assertTrue(limit.observe((123,456)))
                prog.save("ready")
                before=read(path)
                self.assertEqual(before["measured_bytes"],579)
                self.assertEqual(before["remaining_bytes_upper_bound"],g.MAX_BYTES-579)
                self.assertFalse(before["accounting_exact"])
                limit.last=(0,0)
                with self.assertRaises(ValueError):prog.save("paused")
                self.assertEqual(read(path),before)
                limit.last=(123,456)
                prog.save("paused")
                limit.reason="operator_stop"
                prog.save("stopped")
                self.assertEqual(read(path)["reason"],"operator_stop")
                with self.assertRaises(ValueError):prog.save("ready")
                self.assertEqual(set(x.name for x in Path(root).iterdir()),{"status.json"})

    def test_arm_requires_explicit_confirmation(self):
        with mock.patch.object(g,"arm") as arm:
            with mock.patch.object(g.os,"geteuid",return_value=0),mock.patch.object(g.sys,"argv",["gate","arm"]):
                self.assertEqual(g.main(),1)
            arm.assert_not_called()

if __name__=="__main__":
    unittest.main()
