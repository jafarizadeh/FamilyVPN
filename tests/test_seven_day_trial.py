"""Synthetic-only seven-day authorization, restart, expiry and unit contracts."""
import contextlib
import copy
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import family_trial_session as session
from scripts import family_trial_bundle as bundle
from scripts import pilot_runtime as runtime
from scripts import prepare_external_pilot as pilot

NOW=2000000000
DIGEST="a"*64
DIR="/usr/local/lib/familyvpn-ops/release-0123456789abcdef"
DURATION=604800


def record():
    return session.create_record(DIGEST,NOW,runtime_seconds=DURATION)


def claim(start=NOW+100):
    return {"version":2,"started_unix":start,"ends_unix":start+DURATION,
            "runtime_seconds":DURATION,"fingerprint":DIGEST}


class LeaseTests(unittest.TestCase):
    def test_short_activation_then_seven_days_from_actual_claim(self):
        r=record();c=claim()
        self.assertEqual(r["admit_before_unix"],NOW+7200)
        self.assertEqual(session.validate_record(r,DIGEST,NOW+100,admission=True),NOW+7200)
        self.assertEqual(session.validate_record(r,DIGEST,NOW+90000,consumption=c),c["ends_unix"])
        with self.assertRaises(RuntimeError):session.validate_record(r,DIGEST,NOW+7200)
        with self.assertRaises(RuntimeError):session.validate_record(r,DIGEST,NOW+7150,admission=True)

    def test_exact_absolute_boundary_and_clock_rollback(self):
        r=record();c=claim()
        self.assertEqual(session.validate_record(r,DIGEST,c["ends_unix"]-1,consumption=c),c["ends_unix"])
        for t in (c["ends_unix"],c["ends_unix"]+1):
            with self.assertRaises(session.TrialExpired):
                session.validate_record(r,DIGEST,t,consumption=c)
        with self.assertRaises(RuntimeError):
            session.validate_record(r,DIGEST,c["started_unix"]-1,consumption=c)

    def test_duration_and_claim_tampering_are_rejected(self):
        r=record()
        for value in (True,0,1201,604799,604801,1209600):
            with self.subTest(value=value),self.assertRaises((ValueError,RuntimeError)):
                session.create_record(DIGEST,NOW,runtime_seconds=value)
        for changes in ({"ends_unix":NOW+100+DURATION+1},{"started_unix":NOW-1},
                        {"runtime_seconds":True},{"runtime_seconds":1209600},
                        {"fingerprint":"b"*64},{"version":True},{"extra":1}):
            with self.subTest(change=list(changes)),self.assertRaises(RuntimeError):
                session.validate_record(r,DIGEST,NOW+100,consumption=dict(claim(),**changes))
        with self.assertRaises(RuntimeError):
            session.validate_record(r,DIGEST,NOW+7200,consumption=claim(NOW+7200))

    def test_extended_consumption_is_durable_exclusive_and_group_readable(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"session.json").write_text(json.dumps(record()))
            (root/"admission.json").write_text(json.dumps({"runtime_seconds":DURATION}))
            with mock.patch.object(session,"fingerprint",return_value=DIGEST), \
                 mock.patch.object(session.time,"time",return_value=NOW+100), \
                 mock.patch.object(pilot,"protected",side_effect=lambda p,m:p.read_bytes()), \
                 mock.patch.object(session.os,"fchown") as ownership:
                session.claim(root,root/"units")
                c=json.loads((root/"consumed").read_text())
                self.assertEqual(c,claim())
                self.assertEqual((root/"consumed").stat().st_mode&0o777,0o640)
                self.assertEqual(ownership.call_count,1)
                self.assertEqual(session.verify(root,root/"units",now=NOW+90000),c["ends_unix"])
                self.assertEqual(session.inspect_consumed(root,{"runtime_seconds":DURATION}),c)
                with self.assertRaises(RuntimeError):session.claim(root,root/"units")
                self.assertEqual(json.loads((root/"consumed").read_text()),c)

    def test_guard_unit_is_bound_into_extended_fingerprint(self):
        root=Path("/synthetic/root");units=Path("/synthetic/units")
        def material(path,mode):
            return b"familyvpn-pilot-prepared-v3\n" if path.name=="marker" else path.name.encode()
        with mock.patch.object(pilot,"protected",side_effect=material):
            before=session.fingerprint(root,units)
            self.assertIn(pilot.GUARD,session.unit_names(root))
        with mock.patch.object(pilot,"protected",side_effect=lambda p,m:
                               b"changed" if p.name==pilot.GUARD else material(p,m)):
            self.assertNotEqual(session.fingerprint(root,units),before)

    def test_before_admission_lifetime_cannot_be_extended(self):
        r=record()
        for changes in ({"admit_before_unix":NOW+7201},{"runtime_seconds":1200},
                        {"issued_unix":True},{"version":3}):
            with self.subTest(change=list(changes)),self.assertRaises(RuntimeError):
                session.validate_record(dict(r,**changes),DIGEST,NOW)


class UnitTests(unittest.TestCase):
    def test_default_units_keep_original_single_short_trial(self):
        fw,main=pilot.render_units(["8.8.4.4/32"])
        self.assertIn("RuntimeMaxSec=20min",main)
        self.assertIn("Restart=no",main)
        self.assertNotIn(pilot.GUARD,main)
        self.assertNotIn("[Install]",main)
        self.assertNotIn("ExecStop",fw)

    def test_extended_units_boot_recovery_and_absolute_deadline_entrypoints(self):
        fw,main=pilot.render_units(["8.8.4.4/32"],runtime_seconds=DURATION,runtime_dir=DIR)
        guard=pilot.render_support_units(DIR)[pilot.GUARD]
        for line in (f"Requires={pilot.FIREWALL} {pilot.GUARD}",
                     f"BindsTo={pilot.FIREWALL} {pilot.GUARD}",
                     f"After={pilot.FIREWALL} {pilot.GUARD} network-online.target",
                     "Restart=on-failure","RuntimeMaxSec=7d","WantedBy=multi-user.target",
                     f"ConditionPathExists={pilot.BASE}/consumed"):
            self.assertIn(line,main.splitlines())
        self.assertIn(f"ExecCondition=+/usr/bin/python3 {DIR}/pilot_runtime.py within-window",main)
        self.assertIn(f"ExecStartPre=+/usr/bin/python3 {DIR}/pilot_runtime.py start-check",main)
        self.assertIn(f"ExecStart=/usr/bin/python3 {DIR}/pilot_runtime.py run",main)
        self.assertIn("RestartPreventExitStatus=78 124",main)
        for line in ("RuntimeDirectory=familyvpn-pilot-control","RuntimeDirectoryMode=0700",
                     "RuntimeDirectoryPreserve=yes","ReadWritePaths=/run/familyvpn-pilot-control"):
            self.assertIn(line,guard.splitlines())
        self.assertIn("ReadWritePaths=/run/familyvpn-pilot-control",main)
        self.assertNotIn("/run/lock/familyvpn-pilot-operation.lock",main+guard)
        self.assertNotIn("ExecStop",fw)

    def test_managed_guard_boot_restores_baseline_without_starting_lan_stage(self):
        guard=pilot.render_support_units(DIR)[pilot.GUARD]
        fields=dict(line.split("=",1) for line in guard.splitlines() if "=" in line)
        required=set(fields["Requires"].split())
        after=set(fields["After"].split())
        preserved={"familyvpn-stage-firewall.service","familyvpn-stage-guard.timer","ssh.service"}
        self.assertTrue(preserved<=required)
        self.assertTrue(preserved<=after)
        self.assertNotIn("familyvpn-stage.service",required|after|set(fields.get("Wants","").split()))
        self.assertEqual(set(fields["BindsTo"].split()),{pilot.FIREWALL})

    def test_untrusted_runtime_command_injection_and_bad_durations_rejected(self):
        for value in (None,"/tmp/runtime","/usr/local/lib/familyvpn-ops/current",
                      DIR+"/",DIR+"\nExecStart=/bin/sh"):
            with self.assertRaises(ValueError):
                pilot.render_units([],runtime_seconds=DURATION,runtime_dir=value)
        with self.assertRaises(ValueError):
            pilot.render_units([],runtime_seconds=1200,runtime_dir=DIR)

    def test_effective_systemd_duration_formats(self):
        for value in ("1w","7d","604800s","168h","6d 24h"):
            self.assertEqual(runtime.timespan_seconds(value),DURATION)
        self.assertEqual(runtime.timespan_seconds("20min"),1200)
        for value in ("infinity","1w ignored","-1w","1w0garbage"):
            with self.assertRaises(RuntimeError):runtime.timespan_seconds(value)


class LauncherTests(unittest.TestCase):
    def test_restart_executes_only_remaining_original_interval(self):
        a=SimpleNamespace(pw_uid=12345,pw_gid=12345)
        for elapsed in (100.5,86400.5,604799.5):
            with self.subTest(elapsed=elapsed), \
                 mock.patch.object(runtime.pwd,"getpwnam",return_value=a), \
                 mock.patch.object(runtime.os,"geteuid",return_value=12345), \
                 mock.patch.object(runtime.os,"getegid",return_value=12345), \
                 mock.patch.object(runtime.session,"read_run_claim",return_value=claim(NOW)), \
                 mock.patch.object(runtime.time,"time",return_value=NOW+elapsed), \
                 mock.patch.object(runtime.os,"execv") as execute:
                runtime.run_deadline()
                args=execute.call_args.args[1]
                self.assertEqual(args[3],format(DURATION-elapsed,".3f")+"s")
                self.assertEqual(args[-3:],["run","-config",str(pilot.BASE/"config.json")])

    def test_expired_or_early_clock_never_executes(self):
        a=SimpleNamespace(pw_uid=12345,pw_gid=12345)
        for now in (NOW-1,NOW+DURATION):
            with self.subTest(now=now), \
                 mock.patch.object(runtime.pwd,"getpwnam",return_value=a), \
                 mock.patch.object(runtime.os,"geteuid",return_value=12345), \
                 mock.patch.object(runtime.os,"getegid",return_value=12345), \
                 mock.patch.object(runtime.session,"read_run_claim",return_value=claim(NOW)), \
                 mock.patch.object(runtime.time,"time",return_value=now), \
                 mock.patch.object(runtime.os,"execv") as execute:
                with self.assertRaises(RuntimeError):runtime.run_deadline()
                execute.assert_not_called()



class ManagedSocketTests(unittest.TestCase):
    def test_listener_must_have_dedicated_identity_and_same_unit_cgroup(self):
        addr=ipaddress.IPv4Address("192.168.50.1")
        account=SimpleNamespace(pw_uid=12345,pw_gid=12345)
        for actual_uid,actual_group,valid in (
                (12345,"/system.slice/familyvpn-pilot.service",True),
                (0,"/system.slice/familyvpn-pilot.service",False),
                (12345,"/system.slice/unrelated.service",False)):
            def read(path):
                if path.name=="status":
                    return "Uid: "+(" ".join([str(actual_uid)]*4))+"\nGid: "+(" ".join(["12345"]*4))+"\n"
                return "0::"+actual_group+"\n"
            with self.subTest(valid=valid,uid=actual_uid), \
                 mock.patch.object(runtime,"cmd",return_value='LISTEN 0 128 192.168.50.1:18444 0.0.0.0:* users:(("xray",pid=1234,fd=5))'), \
                 mock.patch.object(runtime,"properties",return_value={"ControlGroup":"/system.slice/familyvpn-pilot.service"}), \
                 mock.patch.object(Path,"read_text",autospec=True,side_effect=read):
                if valid:runtime.verify_managed_socket(addr,account)
                else:
                    with self.assertRaises(RuntimeError):runtime.verify_managed_socket(addr,account)

class WanHealthTests(unittest.TestCase):
    def test_outage_tolerated_only_when_explicit_and_never_accepts_known_change(self):
        wan=ipaddress.IPv4Address("8.8.4.4")
        with mock.patch.object(runtime,"cmd",side_effect=RuntimeError("observation unavailable")):
            self.assertFalse(runtime.observe_wan(wan,allow_unavailable=True))
            with self.assertRaises(RuntimeError):runtime.observe_wan(wan)
        with mock.patch.object(runtime,"cmd",return_value="ip=8.8.8.8\n"):
            with self.assertRaisesRegex(RuntimeError,"WAN changed"):
                runtime.observe_wan(wan,allow_unavailable=True)
        with mock.patch.object(runtime,"cmd",return_value="ip=8.8.4.4\n"):
            self.assertTrue(runtime.observe_wan(wan,allow_unavailable=True))


class ManagedControlTests(unittest.TestCase):
    def test_admission_releases_exclusive_lock_before_service_start(self):
        depth=[0];started=[False]
        @contextlib.contextmanager
        def lock(**kw):
            depth[0]+=1
            try:yield
            finally:depth[0]-=1
        def command(*args,**kw):
            if args[:2] in (("systemctl","start"),("systemctl","enable")):
                self.assertEqual(depth[0],0)
            if args[:2]==("systemctl","start"):started[0]=True
            return ""
        def props(unit,*keys):
            return {"ActiveState":"active" if unit==pilot.GUARD and started[0] else "inactive"}
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.object(pilot,"BASE",Path(d)), \
             mock.patch.object(runtime,"operation_lock",side_effect=lock), \
             mock.patch.object(runtime,"managed_admission"), \
             mock.patch.object(runtime,"check",return_value=("synthetic",SimpleNamespace())), \
             mock.patch.object(runtime,"properties",side_effect=props), \
             mock.patch.object(runtime,"cmd",side_effect=command), \
             mock.patch.object(runtime.session,"claim") as consume, \
             mock.patch.object(runtime,"verify_listener"):
            runtime.admit_managed()
            consume.assert_called_once()
            self.assertFalse((Path(d)/"admitted").exists())

    def test_failed_exclusive_marker_creation_preserves_foreign_marker(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            def race(marker):
                marker.write_text("foreign operation")
                raise FileExistsError("exclusive create failed")
            with mock.patch.object(pilot,"BASE",root), \
                 mock.patch.object(runtime,"operation_lock",return_value=contextlib.nullcontext()), \
                 mock.patch.object(runtime,"managed_admission"), \
                 mock.patch.object(runtime,"check",return_value=("synthetic",SimpleNamespace())), \
                 mock.patch.object(runtime,"properties",return_value={"ActiveState":"inactive"}), \
                 mock.patch.object(runtime,"cmd",return_value=""), \
                 mock.patch.object(runtime.session,"claim"), \
                 mock.patch.object(runtime,"make_admission_marker",side_effect=race), \
                 mock.patch.object(runtime,"finish_managed") as finish:
                with self.assertRaises(FileExistsError):runtime.admit_managed()
                finish.assert_called_once()
                self.assertEqual((root/"admitted").read_text(),"foreign operation")

    def test_supervisor_recovers_inactive_main_after_releasing_shared_lock(self):
        depth=[0];starts=[]
        @contextlib.contextmanager
        def lock(**kw):
            self.assertFalse(kw["exclusive"])
            depth[0]+=1
            try:yield
            finally:depth[0]-=1
        def command(*args,**kw):
            if args[:3]==("systemctl","--no-block","start"):
                self.assertEqual(depth[0],0);starts.append(args)
            return ""
        with mock.patch.object(runtime,"operation_lock",side_effect=lock), \
             mock.patch.object(runtime,"require_run_claim",return_value=NOW+DURATION), \
             mock.patch.object(runtime,"check",return_value=("synthetic",SimpleNamespace())) as check, \
             mock.patch.object(runtime,"properties",return_value={"ActiveState":"inactive"}), \
             mock.patch.object(Path,"exists",return_value=False), \
             mock.patch.object(runtime,"cmd",side_effect=command), \
             mock.patch.object(runtime.time,"sleep",side_effect=StopIteration):
            with self.assertRaises(StopIteration):runtime.guard_managed()
        self.assertEqual(starts,[("systemctl","--no-block","start",pilot.SERVICE)])
        check.assert_called_once_with(allow_unavailable_wan=True)

    def test_unavailable_wan_suspends_without_disabling_or_renewing_lease(self):
        with mock.patch.object(runtime,"operation_lock",return_value=contextlib.nullcontext()), \
             mock.patch.object(runtime,"require_run_claim",return_value=NOW+DURATION), \
             mock.patch.object(runtime,"check",side_effect=runtime.WanObservationUnavailable("unavailable")), \
             mock.patch.object(runtime,"cmd") as cmd, \
             mock.patch.object(runtime,"stop") as stop, \
             mock.patch.object(runtime.session,"claim") as consume, \
             mock.patch.object(runtime.time,"sleep",side_effect=StopIteration):
            with self.assertRaises(StopIteration):runtime.guard_managed()
        stop.assert_called_once()
        cmd.assert_not_called()
        consume.assert_not_called()

    def test_expiry_and_policy_failure_disable_and_stop_without_new_claim(self):
        for error in (session.TrialExpired("expired"),RuntimeError("isolation changed")):
            with self.subTest(error=type(error).__name__), \
                 mock.patch.object(runtime,"operation_lock",return_value=contextlib.nullcontext()), \
                 mock.patch.object(runtime,"require_run_claim",side_effect=error), \
                 mock.patch.object(runtime,"cmd") as cmd, \
                 mock.patch.object(runtime,"stop") as stop, \
                 mock.patch.object(runtime.session,"claim") as consume:
                runtime.guard_managed()
                cmd.assert_called_once_with("systemctl","disable",pilot.SERVICE,pilot.GUARD)
                stop.assert_called_once()
                consume.assert_not_called()

    def test_finish_stops_supervisor_before_main_and_preserves_claim(self):
        calls=[]
        with mock.patch.object(runtime,"cmd",side_effect=lambda *a,**kw:calls.append(a) or ""), \
             mock.patch.object(runtime,"stop",side_effect=lambda:calls.append(("stop-main",))), \
             mock.patch.object(runtime,"properties",return_value={
                 "ActiveState":"inactive","MainPID":"0","ControlPID":"0"}), \
             mock.patch.object(Path,"unlink") as remove:
            runtime.finish_managed()
        self.assertEqual(calls,[
            ("systemctl","disable",pilot.SERVICE,pilot.GUARD),
            ("systemctl","stop",pilot.GUARD),("stop-main",)])
        remove.assert_not_called()


if __name__=="__main__":unittest.main()
