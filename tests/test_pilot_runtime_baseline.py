"""Synthetic baseline and lock checks; no device/secret access."""
import contextlib
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import pilot_runtime as runtime
from scripts import family_trial_session as session


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.properties=mock.patch.object(runtime,"properties")
        self.props=self.properties.start()
        self.addCleanup(self.properties.stop)
        self.command=mock.patch.object(runtime,"cmd",return_value="")
        self.cmd=self.command.start()
        self.addCleanup(self.command.stop)

    def test_inactive_baseline_preserves_stop_and_checks_each_required_service(self):
        self.props.return_value={"ActiveState":"inactive","MainPID":"0","ControlPID":"0"}
        runtime.check_baseline_state({"version":1,"stage_state":"inactive"})
        self.props.assert_called_once_with(runtime.stage.SERVICE,"ActiveState","MainPID","ControlPID")
        self.assertEqual(self.cmd.call_args_list,[
            mock.call("systemctl","is-active","familyvpn-stage-firewall"),
            mock.call("systemctl","is-active","familyvpn-stage-guard.timer"),
            mock.call("systemctl","is-active","ssh")])
        self.assertFalse(any("start" in c.args for c in self.cmd.call_args_list))

    def test_active_baseline_requires_running_pid(self):
        self.props.return_value={"ActiveState":"active","MainPID":"12345","ControlPID":"0"}
        runtime.check_baseline_state({"version":1,"stage_state":"active"})
        self.props.return_value={"ActiveState":"active","MainPID":"0","ControlPID":"0"}
        with self.assertRaises(RuntimeError):
            runtime.check_baseline_state({"version":1,"stage_state":"active"})

    def test_invalid_schema_or_changing_state_rejected(self):
        for record in ({"version":True,"stage_state":"inactive"},
                       {"version":1,"stage_state":"failed"},
                       {"version":1,"stage_state":"inactive","ignore_ssh":True},
                       {"version":1},[]):
            with self.subTest(record=record),self.assertRaises(RuntimeError):
                runtime.validate_baseline(record)
        for values in ({"ActiveState":"active","MainPID":"55","ControlPID":"0"},
                       {"ActiveState":"inactive","MainPID":"7","ControlPID":"0"},
                       {"ActiveState":"inactive","MainPID":"0","ControlPID":"7"},
                       {"ActiveState":"inactive","MainPID":"-1","ControlPID":"0"}):
            self.props.return_value=values
            with self.subTest(values=values),self.assertRaises(RuntimeError):
                runtime.check_baseline_state({"version":1,"stage_state":"inactive"})

    def test_each_missing_guard_management_or_firewall_is_fatal(self):
        self.props.return_value={"ActiveState":"inactive","MainPID":"0","ControlPID":"0"}
        for unit in ("familyvpn-stage-firewall","familyvpn-stage-guard.timer","ssh"):
            def command(*args):
                if args[-1]==unit:raise RuntimeError("synthetic unit unavailable")
                return ""
            self.cmd.side_effect=command
            with self.subTest(unit=unit),self.assertRaises(RuntimeError):
                runtime.check_baseline_state({"version":1,"stage_state":"inactive"})

    def test_runtime_reads_preserved_baseline_and_does_not_recapture(self):
        root=Path("/synthetic/pilot")
        self.props.return_value={"ActiveState":"inactive","MainPID":"0","ControlPID":"0"}
        with mock.patch.object(session,"read_json",return_value={"version":1,"stage_state":"inactive"}) as read, \
             mock.patch.object(runtime,"capture_baseline",side_effect=AssertionError("must not recapture")):
            runtime.check_baseline(root)
        read.assert_called_once_with(root/"baseline.json")
        self.assertIn(("baseline.json",0o600),session.MATERIALS)

    def test_capture_is_read_only_and_refuses_unstable_stage(self):
        self.props.side_effect=[{"ActiveState":"inactive"},
                                {"ActiveState":"inactive","MainPID":"0","ControlPID":"0"}]
        self.assertEqual(runtime.capture_baseline(),{"version":1,"stage_state":"inactive"})
        self.props.side_effect=[{"ActiveState":"deactivating"}]
        with self.assertRaises(RuntimeError):runtime.capture_baseline()


class LockTests(unittest.TestCase):
    def setUp(self):
        mkdir=mock.patch.object(Path,"mkdir")
        stat_mock=mock.patch.object(Path,"lstat",return_value=SimpleNamespace(
            st_mode=stat.S_IFDIR|0o700,st_uid=0))
        self.mkdir=mkdir.start();self.parent_stat=stat_mock.start()
        self.addCleanup(mkdir.stop);self.addCleanup(stat_mock.stop)

    def test_lock_parent_is_private_root_directory(self):
        for change in ({"st_uid":1000},{"st_mode":stat.S_IFDIR|0o755},
                       {"st_mode":stat.S_IFLNK|0o700}):
            value=dict(st_mode=stat.S_IFDIR|0o700,st_uid=0);value.update(change)
            self.parent_stat.return_value=SimpleNamespace(**value)
            with mock.patch.object(session.os,"geteuid",return_value=0), \
                 mock.patch.object(session.os,"open") as opened:
                with self.assertRaises(RuntimeError):
                    with session.operation_lock():pass
                opened.assert_not_called()

    def test_lock_requires_root_and_private_single_link_regular_file(self):
        with mock.patch.object(session.os,"geteuid",return_value=1000), \
             mock.patch.object(session.os,"open") as opened:
            with self.assertRaises(RuntimeError):
                with session.operation_lock():pass
            opened.assert_not_called()
        for change in ({"st_uid":1000},{"st_nlink":2},{"st_mode":stat.S_IFREG|0o644},
                       {"st_mode":stat.S_IFLNK|0o600}):
            meta=dict(st_mode=stat.S_IFREG|0o600,st_uid=0,st_nlink=1)
            meta.update(change)
            with mock.patch.object(session.os,"geteuid",return_value=0), \
                 mock.patch.object(session.os,"open",return_value=17), \
                 mock.patch.object(session.os,"fstat",return_value=SimpleNamespace(**meta)), \
                 mock.patch.object(session.os,"close") as close, \
                 mock.patch.object(session.fcntl,"flock") as flock:
                with self.assertRaises(RuntimeError):
                    with session.operation_lock():pass
                close.assert_called_once_with(17)
                flock.assert_not_called()

    def test_lock_uses_nofollow_nonblocking_and_closes_on_exception(self):
        meta=SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0,st_nlink=1)
        with mock.patch.object(session.os,"geteuid",return_value=0), \
             mock.patch.object(session.os,"open",return_value=17) as opened, \
             mock.patch.object(session.os,"fstat",return_value=meta), \
             mock.patch.object(session.os,"close") as close, \
             mock.patch.object(session.fcntl,"flock") as flock:
            with self.assertRaisesRegex(RuntimeError,"inside"):
                with session.operation_lock(exclusive=False):raise RuntimeError("inside")
            self.assertTrue(opened.call_args.args[1]&session.os.O_NOFOLLOW)
            flock.assert_called_once_with(17,session.fcntl.LOCK_SH|session.fcntl.LOCK_NB)
            close.assert_called_once_with(17)


if __name__=="__main__":unittest.main()
