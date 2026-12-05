"""Offline runtime checks; all host operations are blocked or mocked.

Public-shaped addresses below are fixed synthetic validator inputs, never probed.
Marker failure/reuse tests verify the corrected fail-closed operator path.
"""
import contextlib
import copy
import io
import ipaddress
import json
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import pilot_runtime as runtime

pilot = runtime.pilot
ADDR = ipaddress.IPv4Address("192.168.50.1")
WAN = ipaddress.IPv4Address("8.8.4.4")
SOURCE = ipaddress.IPv4Address("9.9.9.9")
UID = 12345
ACCOUNT = SimpleNamespace(pw_uid=UID, pw_gid=UID)
ROOT = Path(__file__).resolve().parents[1]


def nft_sample():
    """Independent rule fixture, never generated through expected_policy()."""
    m, p, meta = runtime.audit.match, runtime.audit.payload, runtime.audit.meta
    counter = {"counter": None}
    deny = [{"prefix": {"addr": str(n.network_address), "len": n.prefixlen}}
            for n in map(ipaddress.IPv4Network, reversed(runtime.stage.BLOCKED))]
    deny.append(str(WAN))  # nft can emit a /32 as a bare address.
    rules = {
        "input": [
            [m(p("ip", "daddr"), str(ADDR)), m(p("tcp", "dport"), 18444),
             m(meta("iifname"), "eth0"), m(p("ip", "saddr"), str(SOURCE)),
             counter, {"accept": None}],
            [m(p("tcp", "dport"), 18444), counter, {"drop": None}]],
        "output": [
            [m(meta("skuid"), UID), m(meta("oifname"), "eth0", "!="), counter,
             {"reject": {"type": "icmpx", "expr": "port-unreachable"}}],
            [m(meta("skuid"), UID), m(meta("nfproto"), "ipv6"), counter,
             {"reject": {"type": "icmpv6", "expr": "port-unreachable"}}],
            [m(meta("skuid"), UID), m(p("ip", "daddr"), {"set": deny}), counter,
             {"reject": {"type": "icmp", "expr": "port-unreachable"}}]]}
    base = {"family": "inet", "table": pilot.TABLE}
    rows = [{"metainfo": {"json_schema_version": 1}},
            {"table": {"family": "inet", "name": pilot.TABLE, "handle": 1}}]
    rows += [{"chain": {**base, "name": n, "type": "filter", "hook": n,
                        "prio": -5, "policy": "accept", "handle": 2}}
             for n in rules]
    rows += [{"rule": {**base, "chain": n, "expr": copy.deepcopy(rule), "handle": i + 3}}
             for n, entries in rules.items() for i, rule in enumerate(entries)]
    return {"nftables": rows}


class OfflineTests(unittest.TestCase):
    def patch(self, target, **kwargs):
        patcher = mock.patch(target, **kwargs)
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def setUp(self):
        for target in ("subprocess.run", "subprocess.Popen", "socket.socket",
                       "socket.create_connection", "socket.getaddrinfo",
                       "pwd.getpwnam", "pwd.getpwall", "grp.getgrnam", "grp.getgrall",
                       "os.chown", "os.umask", "scripts.prepare_external_pilot.protected"):
            self.patch(target, side_effect=AssertionError("unmocked host operation"))
        self.patch("scripts.pilot_runtime.operation_lock", return_value=contextlib.nullcontext())
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)


class PolicyTests(OfflineTests):
    def expected(self, **changes):
        values = dict(addr=ADDR, wan=WAN, source=SOURCE, uid=UID)
        values.update(changes)
        return runtime.expected_policy(**values)

    def test_independent_fixture_matches_expected_without_mutation(self):
        sample = nft_sample()
        saved = copy.deepcopy(sample)
        self.assertEqual(runtime.normalized_live_policy(sample), self.expected())
        self.assertEqual(sample, saved)

    def test_handles_and_equivalent_split_reordered_sets_are_normalized(self):
        sample = nft_sample()
        for row in sample["nftables"][1:]:
            next(iter(row.values()))["handle"] = 98765
        values = sample["nftables"][-1]["rule"]["expr"][1]["match"]["right"]["set"]
        values.remove({"prefix": {"addr": "10.0.0.0", "len": 8}})
        values.extend(["10.128.0.0/9", "10.0.0.0/9"])
        values.reverse()
        self.assertEqual(runtime.normalized_live_policy(sample), self.expected())

    def test_each_missing_or_extra_rule_differs(self):
        for index in range(4, 9):
            for duplicate in (False, True):
                with self.subTest(index=index, duplicate=duplicate):
                    sample = nft_sample()
                    rows = sample["nftables"]
                    if duplicate:
                        rows.append(copy.deepcopy(rows[index]))
                    else:
                        rows.pop(index)
                    self.assertNotEqual(runtime.normalized_live_policy(sample), self.expected())

    def test_rule_order_is_preserved_for_both_chains(self):
        for first, second in ((4, 5), (6, 7), (7, 8)):
            with self.subTest(first=first, second=second):
                sample = nft_sample()
                rows = sample["nftables"]
                rows[first], rows[second] = rows[second], rows[first]
                self.assertNotEqual(runtime.normalized_live_policy(sample), self.expected())

    def test_changed_port_interface_verdict_or_missing_deny_differs(self):
        for change in (lambda r: r[4]["rule"]["expr"][1]["match"].update(right=18443),
                       lambda r: r[4]["rule"]["expr"][2]["match"].update(right="wlan0"),
                       lambda r: r[5]["rule"]["expr"].__setitem__(-1, {"accept": None}),
                       lambda r: r[8]["rule"]["expr"][1]["match"]["right"]["set"].pop()):
            sample = nft_sample()
            change(sample["nftables"])
            self.assertNotEqual(runtime.normalized_live_policy(sample), self.expected())

    def test_wrong_source_uid_bind_or_stale_wan_differs(self):
        for changes in ({"source": ipaddress.IPv4Address("9.9.9.10")}, {"uid": UID + 1},
                        {"addr": ipaddress.IPv4Address("192.168.50.2")},
                        {"wan": ipaddress.IPv4Address("8.8.8.8")}):
            with self.subTest(changes=changes):
                self.assertNotEqual(runtime.normalized_live_policy(nft_sample()),
                                    self.expected(**changes))

    def test_missing_duplicate_or_foreign_structure_is_rejected(self):
        mutations = [lambda rows, i=i: rows.pop(i) for i in range(4)]
        mutations += [lambda rows, i=i: rows.append(copy.deepcopy(rows[i])) for i in range(4)]
        mutations += [lambda r: r[2]["chain"].update(prio=0),
                      lambda r: r[3]["chain"].update(policy="drop"),
                      lambda r: r[4]["rule"].update(table="foreign"),
                      lambda r: r[4]["rule"].update(comment="unexpected"),
                      lambda r: r.append({"set": {"name": "unexpected"}})]
        for index, change in enumerate(mutations):
            with self.subTest(index=index):
                sample = nft_sample()
                change(sample["nftables"])
                with self.assertRaises(RuntimeError):
                    runtime.normalized_live_policy(sample)

    def test_unit_requires_marker_and_firewall_without_restart_or_boot_enable(self):
        firewall, service = pilot.render_units([str(WAN) + "/32"])
        for line in ("Restart=no", "RuntimeMaxSec=20min",
                     f"ConditionPathExists={pilot.BASE}/admitted",
                     f"Requires={pilot.FIREWALL}", f"BindsTo={pilot.FIREWALL}"):
            self.assertIn(line, service.splitlines())
        self.assertNotIn("[Install]", service + firewall)
        self.assertNotIn("ExecStop", firewall)


class ControlTests(OfflineTests):
    def setUp(self):
        super().setUp()
        self.cmd = self.patch("scripts.pilot_runtime.cmd", return_value="")
        self.properties = self.patch("scripts.pilot_runtime.properties",
                                     return_value={"ActiveState": "inactive", "MainPID": "0", "ControlPID": "0"})
        self.check = self.patch("scripts.pilot_runtime.check", return_value=(ADDR, ACCOUNT))
        self.sleep = self.patch("scripts.pilot_runtime.time.sleep")

    def test_stop_confirms_inactive_or_failed_and_retains_firewall(self):
        for state in ("inactive", "failed"):
            self.cmd.reset_mock()
            self.properties.return_value = {"ActiveState": state, "MainPID": "0", "ControlPID": "0"}
            runtime.stop()
            self.assertEqual(self.cmd.call_args_list, [
                mock.call("systemctl", "stop", pilot.SERVICE, timeout=60),
                mock.call("ss", "-H", "-lnt", "sport", "=", ":18444"),
                mock.call("ss", "-H", "-tn", "state", "established", "sport", "=", ":18444")])

    def test_stop_rejects_active_state_pid_or_remaining_listener(self):
        for state, pid, listener in (("active", "0", ""), ("inactive", "7", ""),
                                     ("inactive", "0", "synthetic listener")):
            self.properties.return_value = {"ActiveState": state, "MainPID": pid, "ControlPID": "0"}
            self.cmd.return_value = listener
            with self.assertRaisesRegex(RuntimeError, "Pilot stop unconfirmed"):
                runtime.stop()

    def test_stop_rejects_remaining_control_process_or_established_connection(self):
        self.properties.return_value={"ActiveState":"inactive","MainPID":"0","ControlPID":"9"}
        with self.assertRaisesRegex(RuntimeError,"Pilot stop unconfirmed"):runtime.stop()
        self.properties.return_value={"ActiveState":"inactive","MainPID":"0","ControlPID":"0"}
        self.cmd.side_effect=["","","synthetic connection"]
        with self.assertRaisesRegex(RuntimeError,"Pilot stop unconfirmed"):runtime.stop()

    def test_stop_command_or_state_query_failure_propagates(self):
        for target in (self.cmd, self.properties):
            with self.subTest(target="command" if target is self.cmd else "properties"):
                target.side_effect = TimeoutError("synthetic timeout")
                with self.assertRaises(TimeoutError):
                    runtime.stop()
                target.side_effect = None
        self.assertTrue(all(c.args[1] != "start" for c in self.cmd.call_args_list))

    def test_inactive_guard_does_not_check_start_or_restart(self):
        runtime.guard()
        self.check.assert_not_called()
        self.cmd.assert_not_called()
        self.sleep.assert_not_called()

    def test_healthy_guard_only_checks_and_waits(self):
        self.properties.side_effect = [{"ActiveState": "active"}, {"ActiveState": "inactive"}]
        with mock.patch.object(runtime, "verify_listener") as listener:
            runtime.guard()
            listener.assert_called_once_with(ADDR, ACCOUNT)
        self.check.assert_called_once_with()
        self.sleep.assert_called_once_with(20)
        self.cmd.assert_not_called()

    def test_guard_policy_or_listener_failure_stops_without_restart(self):
        self.properties.return_value = {"ActiveState": "active"}
        for where in ("check", "verify_listener"):
            with mock.patch.object(runtime, "verify_listener"), \
                    mock.patch.object(runtime, where, side_effect=RuntimeError("synthetic mismatch")), \
                    mock.patch.object(runtime, "stop") as stop:
                runtime.guard()
                stop.assert_called_once_with()
        self.cmd.assert_not_called()
        self.sleep.assert_not_called()

    def test_guard_cli_handles_state_query_failure_and_reports_failed_stop(self):
        self.properties.side_effect = RuntimeError("synthetic private detail")
        for error in (None, RuntimeError("synthetic stop detail")):
            self.output.seek(0)
            self.output.truncate()
            with mock.patch("sys.argv", ["pilot_runtime", "guard"]), \
                    mock.patch.object(runtime, "stop", side_effect=error) as stop:
                with self.assertRaisesRegex(SystemExit, "^PILOT_RUNTIME_CHECK_FAILED;") as exc:
                    runtime.main()
                stop.assert_called_once_with()
            self.assertNotIn("synthetic", str(exc.exception) + self.output.getvalue())
            self.assertEqual("PILOT_STOP_NOT_CONFIRMED" in self.output.getvalue(), error is not None)
        self.cmd.assert_not_called()

    def test_listener_checks_all_process_uids_and_gids(self):
        self.properties.return_value = {"ActiveState": "active", "MainPID": "424242"}
        self.cmd.return_value = f"LISTEN 0 1 {ADDR}:18444 0.0.0.0:*"
        for field in (None, "Uid", "Gid"):
            ids = {"Uid": [str(UID)] * 4, "Gid": [str(UID)] * 4}
            if field:
                ids[field][2] = str(UID + 1)
            status = "\n".join(k + ":\t" + " ".join(v) for k, v in ids.items())
            with mock.patch.object(Path, "read_text", return_value=status) as read:
                if field:
                    with self.assertRaisesRegex(RuntimeError, "Running process identity differs"):
                        runtime.verify_listener(ADDR, ACCOUNT)
                else:
                    runtime.verify_listener(ADDR, ACCOUNT)
                read.assert_called_once_with()

    def test_listener_timeout_is_bounded_and_never_starts_service(self):
        with self.assertRaisesRegex(RuntimeError, "Expected pilot listener unavailable"):
            runtime.verify_listener(ADDR, ACCOUNT)
        self.assertEqual(self.properties.call_count, 50)
        self.assertEqual(self.sleep.call_args_list, [mock.call(.2)] * 50)
        self.cmd.assert_not_called()


class AdmissionTests(OfflineTests):
    def setUp(self):
        super().setUp()
        directory = tempfile.TemporaryDirectory(prefix=".pilot-runtime-test-", dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.marker = self.base / "admitted"
        self.patch("scripts.prepare_external_pilot.BASE", new=self.base)
        self.check = self.patch("scripts.pilot_runtime.check", return_value=(ADDR, ACCOUNT))
        self.patch("scripts.pilot_runtime.properties", return_value={"ActiveState": "inactive"})
        self.cmd = self.patch("scripts.pilot_runtime.cmd", return_value="")
        self.listener = self.patch("scripts.pilot_runtime.verify_listener")
        self.stop = self.patch("scripts.pilot_runtime.stop")
        self.claim = self.patch("scripts.pilot_runtime.claim_fresh_trial")

    def starts(self):
        return [c for c in self.cmd.call_args_list if c.args[:2] == ("systemctl", "start")]

    def test_success_uses_private_marker_then_removes_it_after_recheck(self):
        events = []
        def check():
            events.append("check")
            self.assertEqual(self.marker.exists(), len(events) > 1)
            return ADDR, ACCOUNT
        def command(*args, **kwargs):
            if args[:2] == ("systemctl", "start"):
                events.append("start")
                self.assertEqual(self.marker.read_text(), "single pilot admission\n")
                self.assertEqual(stat.S_IMODE(self.marker.stat().st_mode), 0o600)
            return ""
        self.check.side_effect = check
        self.cmd.side_effect = command
        self.listener.side_effect = lambda *args: events.append("listener")
        runtime.admit()
        self.assertEqual(events, ["check", "start", "listener", "check"])
        self.assertFalse(self.marker.exists())
        self.assertEqual(len(self.starts()), 1)
        self.stop.assert_not_called()

    def test_failed_preflight_never_creates_marker_or_runs_command(self):
        self.check.side_effect = RuntimeError("synthetic policy mismatch")
        with self.assertRaises(RuntimeError):
            runtime.admit()
        self.cmd.assert_not_called()
        self.stop.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_active_service_or_occupied_port_blocks_admission(self):
        for state, listener in (("active", ""), ("inactive", "synthetic listener")):
            self.cmd.return_value = listener
            with mock.patch.object(runtime, "properties", return_value={"ActiveState": state}):
                with self.assertRaises(RuntimeError):
                    runtime.admit()
            self.assertFalse(self.marker.exists())
            self.assertEqual(self.starts(), [])
        self.stop.assert_not_called()

    def test_config_test_failure_precedes_marker_and_start(self):
        self.cmd.side_effect = ["", RuntimeError("synthetic config rejection")]
        with self.assertRaises(RuntimeError):
            runtime.admit()
        self.assertEqual(self.cmd.call_args_list[-1].args[:3], ("runuser", "-u", pilot.USER))
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.starts(), [])
        self.stop.assert_not_called()

    def test_existing_file_or_dangling_symlink_marker_refuses_start(self):
        for symlink in (False, True):
            if symlink:
                self.marker.symlink_to(self.base / "absent")
            else:
                self.marker.touch(mode=0o600)
            with self.assertRaises(FileExistsError):
                runtime.admit()
            self.assertTrue(self.marker.is_symlink() if symlink else self.marker.is_file())
            self.assertEqual(self.starts(), [])
            self.marker.unlink()
        self.stop.assert_not_called()

    def test_marker_creation_failure_blocks_start(self):
        with mock.patch.object(runtime.os, "open", side_effect=PermissionError("synthetic refusal")):
            with self.assertRaises(PermissionError):
                runtime.admit()
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.starts(), [])
        self.stop.assert_not_called()

    def test_start_listener_interrupt_or_postcheck_failure_stops_and_cleans_marker(self):
        cases = (("start", TimeoutError), ("listener", RuntimeError),
                 ("listener", KeyboardInterrupt), ("postcheck", RuntimeError))
        for where, error_type in cases:
            with self.subTest(where=where, error=error_type.__name__):
                self.cmd.reset_mock(side_effect=True)
                self.listener.reset_mock(side_effect=True)
                self.check.reset_mock(side_effect=True)
                self.stop.reset_mock()
                error = error_type("synthetic failure")
                if where == "start":
                    self.cmd.side_effect = ["", "", error]
                elif where == "listener":
                    self.listener.side_effect = error
                else:
                    self.check.side_effect = [(ADDR, ACCOUNT), error]
                with self.assertRaises(error_type):
                    runtime.admit()
                self.stop.assert_called_once_with()
                self.assertFalse(self.marker.exists())
                self.assertEqual(len(self.starts()), 1)

    def test_stop_failure_still_cleans_marker_and_propagates(self):
        self.listener.side_effect = RuntimeError("synthetic listener failure")
        self.stop.side_effect = RuntimeError("synthetic stop unconfirmed")
        with self.assertRaisesRegex(RuntimeError, "synthetic stop unconfirmed"):
            runtime.admit()
        self.stop.assert_called_once_with()
        self.assertFalse(self.marker.exists())

    def test_consumed_authorization_blocks_repeated_admission(self):
        self.claim.side_effect=[None,RuntimeError("Trial authorization already consumed")]
        runtime.admit()
        with self.assertRaisesRegex(RuntimeError,"already consumed"):runtime.admit()
        self.assertEqual(len(self.starts()),1)
        self.assertFalse(self.marker.exists())

    def test_marker_write_failure_cleans_owned_marker_and_never_starts(self):
        with mock.patch.object(runtime.os,"write",side_effect=OSError("synthetic write failure")):
            with self.assertRaisesRegex(OSError,"synthetic write failure"):runtime.admit()
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.starts(),[])
        self.stop.assert_not_called()

    def test_unlink_failure_stops_and_reports_unconfirmed_cleanup(self):
        with mock.patch.object(Path,"unlink",side_effect=OSError("synthetic unlink failure")):
            with self.assertRaisesRegex(OSError,"synthetic unlink failure"):runtime.admit()
        self.assertTrue(self.marker.exists())
        self.assertEqual(len(self.starts()),1)
        self.stop.assert_called_once_with()
        self.assertNotIn("SINGLE_USE_ADMISSION_REMOVED",self.output.getvalue())

class FreshTrialTests(OfflineTests):
    def test_legacy_pilot_refuses_new_admission(self):
        with mock.patch.object(runtime.session,"read_json",return_value={"port":18444}), \
             mock.patch.object(runtime.session,"claim") as claim:
            with self.assertRaisesRegex(RuntimeError,"Closed legacy pilot"):runtime.claim_fresh_trial()
            claim.assert_not_called()
    def test_new_platform_claims_bound_session(self):
        for mode in ("android","ios"):
            with mock.patch.object(runtime.session,"read_json",return_value={"platform":mode}), \
                 mock.patch.object(runtime.session,"claim") as claim:
                runtime.claim_fresh_trial()
                claim.assert_called_once_with(pilot.BASE,pilot.UNIT)


class CanonicalFreshCheckTests(OfflineTests):
    """Run actual fresh check/admit/guard logic with every host operation mocked."""
    @classmethod
    def setUpClass(cls):
        cls.materials = tempfile.TemporaryDirectory()
        path = Path(cls.materials.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=ByNet canonical synthetic CA",
                        "-addext", "basicConstraints=critical,CA:TRUE",
                        "-keyout", str(path / "key"), "-out", str(path / "ca")],
                       capture_output=True, check=True, timeout=20)
        cls.ca = (path / "ca").read_text()

    @classmethod
    def tearDownClass(cls):
        cls.materials.cleanup()

    def setUp(self):
        super().setUp()
        self.account = SimpleNamespace(pw_name=pilot.USER, pw_uid=UID, pw_gid=UID,
                                       pw_shell="/usr/sbin/nologin", pw_dir="/nonexistent")
        self.group = SimpleNamespace(gr_name=pilot.USER, gr_gid=UID, gr_mem=[])
        self.patch("pwd.getpwnam", return_value=self.account)
        self.patch("pwd.getpwall", return_value=[self.account])
        self.patch("grp.getgrnam", return_value=self.group)
        self.patch("grp.getgrall", return_value=[self.group])
        self.patch("os.geteuid", return_value=0)
        self.patch("pathlib.Path.is_symlink", return_value=False)
        def file_stat(path, *args, **kwargs):
            mode = (stat.S_IFDIR | 0o750) if path == pilot.BASE else (stat.S_IFREG | 0o640)
            return SimpleNamespace(st_mode=mode, st_uid=0, st_gid=UID, st_nlink=1)
        self.patch("pathlib.Path.stat", autospec=True, side_effect=file_stat)
        self.patch("pathlib.Path.lstat", autospec=True, side_effect=file_stat)
        self.old = "00000000-0000-4000-8000-000000000002"
        self.fresh = runtime.bundle.render(str(ADDR), "192.168.50.0/24", str(WAN), str(SOURCE),
                                          UID, "00000000-0000-4000-8000-000000000001", self.ca,
                                          platform="ios", previous_ids=[self.old])
        self.profile = copy.deepcopy(self.fresh["profile"])
        def protected(path, mode):
            paths = {
                pilot.BASE / "marker": b"familyvpn-pilot-prepared-v2\n",
                pilot.BASE / "isolation.nft": self.fresh["isolation"].encode(),
                pilot.BASE / "config.json": json.dumps(self.fresh["config"]).encode(),
                runtime.stage.P / "config.json": json.dumps(
                    {"inbounds": [{"settings": {"clients": [{"id": self.old}]}}]}).encode(),
                pilot.BASE / "ca.crt": self.ca.encode(),
                pilot.BASE / "device.json": json.dumps(self.profile).encode(),
                pilot.UNIT / pilot.SERVICE: self.fresh["service_unit"].encode(),
                pilot.UNIT / pilot.FIREWALL: self.fresh["firewall_unit"].encode(),
            }
            if path not in paths:
                raise AssertionError("unmocked protected read")
            return paths[path]
        self.patch("scripts.prepare_external_pilot.protected", side_effect=protected)
        def read_json(path):
            if path == pilot.BASE / "admission.json":
                return copy.deepcopy(self.fresh["admission"])
            if path == pilot.BASE / "baseline.json":
                return {"version": 1, "stage_state": "inactive"}
            raise AssertionError("unmocked JSON read")
        self.patch("scripts.family_trial_session.read_json", side_effect=read_json)
        self.session_verify = self.patch("scripts.family_trial_session.verify", return_value=9999999999)
        self.claim = self.patch("scripts.family_trial_session.claim")
        self.guard_states = None
        def properties(unit, *keys):
            if unit == pilot.SERVICE:
                values = {
                    "User": pilot.USER, "Group": pilot.USER, "NoNewPrivileges": "yes", "Restart": "no",
                    "RuntimeMaxUSec": "20min",
                    "IPAddressDeny": " ".join(self.fresh["config"]["routing"]["rules"][0]["ip"]),
                    "IPAddressAllow": "", "RestrictNetworkInterfaces": "eth0",
                    "FragmentPath": str(pilot.UNIT / pilot.SERVICE), "DropInPaths": "",
                    "Requires": pilot.FIREWALL, "BindsTo": pilot.FIREWALL, "LoadState": "loaded",
                    "UnitFileState": "static", "NeedDaemonReload": "no", "ActiveState": "inactive",
                    "MainPID": "0", "ControlPID": "0",
                }
                if keys == ("ActiveState",) and self.guard_states is not None:
                    values["ActiveState"] = self.guard_states.pop(0)
            elif unit == pilot.FIREWALL:
                values = {"ActiveState": "active", "FragmentPath": str(pilot.UNIT / pilot.FIREWALL),
                          "DropInPaths": ""}
            elif unit == runtime.stage.SERVICE:
                values = {"ActiveState": "inactive", "MainPID": "0", "ControlPID": "0"}
            else:
                raise AssertionError("unmocked unit read")
            return {key: values[key] for key in keys}
        self.patch("scripts.pilot_runtime.properties", side_effect=properties)
        self.commands = []
        def command(*args, **kwargs):
            self.commands.append(args)
            if args[0] == "curl":
                return "ip=" + str(WAN) + "\n"
            if args[0] == "ip":
                return json.dumps([{"dev": "eth0", "prefsrc": str(ADDR)}])
            if args[0] == "openssl":
                return "synthetic-public-key" if "-pubout" in args or "-pubkey" in args else ""
            if args[0] == "nft":
                return json.dumps(nft_sample())
            if args[0] == "systemctl" and args[1] == "is-active":
                return "\n".join(["active"] * (len(args) - 2))
            if args == ("systemctl", "start", pilot.SERVICE) or args[0] == "runuser":
                return ""
            if args[0] == "ss":
                return ""
            raise AssertionError("unmocked host command")
        self.patch("scripts.pilot_runtime.cmd", side_effect=command)

    def test_check_accepts_current_fresh_profile_and_inactive_stage_baseline(self):
        addr, account = runtime.check()
        self.assertEqual(addr, ADDR)
        self.assertIs(account, self.account)
        self.session_verify.assert_called_once_with(pilot.BASE, pilot.UNIT)
        for unit in ("familyvpn-stage-firewall", "familyvpn-stage-guard.timer", "ssh"):
            self.assertIn(("systemctl", "is-active", unit), self.commands)
        self.assertFalse(any(c[:2] == ("systemctl", "start") for c in self.commands))

    def test_check_rejects_profile_security_mutations_before_admission(self):
        def remove_rule(key):
            self.profile["route"]["rules"] = [r for r in self.profile["route"]["rules"] if key not in r]
        def remove_resolve():
            self.profile["route"]["rules"] = [r for r in self.profile["route"]["rules"]
                                               if r["action"] != "resolve"]
        mutations = [
            lambda: self.profile["outbounds"][0]["tls"].update(insecure=True),
            lambda: self.profile["dns"]["servers"][0].pop("detour"),
            lambda: self.profile["dns"]["servers"][0].update(server="8.8.8.8"),
            lambda: remove_rule("ip_version"),
            lambda: remove_rule("ip_is_private"),
            lambda: remove_rule("ip_cidr"),
            remove_resolve,
            lambda: self.profile["outbounds"][0].update(server="8.8.8.8"),
        ]
        for number, mutate in enumerate(mutations):
            with self.subTest(mutation=number):
                self.profile = copy.deepcopy(self.fresh["profile"])
                mutate()
                with self.assertRaisesRegex(RuntimeError, "Independent trial materials differ"):
                    runtime.check()
        self.claim.assert_not_called()
        self.assertFalse(any(c[:2] == ("systemctl", "start") for c in self.commands))

    def test_admit_runs_fresh_canonical_check_before_and_after_mock_start(self):
        self.patch("pathlib.Path.exists", return_value=False)
        self.patch("os.open", return_value=987654)
        self.patch("os.write", side_effect=lambda fd, data: len(data))
        self.patch("os.fsync", return_value=None)
        self.patch("os.close", return_value=None)
        listener = self.patch("scripts.pilot_runtime.verify_listener")
        marker = self.patch("scripts.pilot_runtime.clear_owned_marker")
        runtime.admit()
        self.assertEqual(self.session_verify.call_count, 2)
        self.claim.assert_called_once_with(pilot.BASE, pilot.UNIT)
        listener.assert_called_once_with(ADDR, self.account)
        marker.assert_called_once_with(pilot.BASE / "admitted")
        self.assertEqual(self.commands.count(("systemctl", "start", pilot.SERVICE)), 1)

    def test_guard_rechecks_fresh_profile_without_starting_or_restarting(self):
        self.guard_states = ["active", "inactive"]
        listener = self.patch("scripts.pilot_runtime.verify_listener")
        self.patch("scripts.pilot_runtime.time.sleep")
        runtime.guard()
        listener.assert_called_once_with(ADDR, self.account)
        self.session_verify.assert_called_once_with(pilot.BASE, pilot.UNIT)
        self.assertFalse(any(c[:2] in (("systemctl", "start"), ("systemctl", "stop"))
                             for c in self.commands))


if __name__ == "__main__":
    unittest.main()
