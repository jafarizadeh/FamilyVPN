"""Offline checks only: synthetic values, temporary files and mocked processes."""
import contextlib
import copy
import io
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import private_stage as stage
from scripts import verify_private_stage as verify

ROOT = Path(__file__).resolve().parents[1]
PROFILE = {"address": "192.168.50.1", "port": 18443,
           "id": "00000000-0000-4000-8000-000000000001",
           "serverName": "familyvpn-stage.invalid"}
NETWORK_ERROR = "Expected eth0 and an RFC1918 LAN host in a /24 to /30 subnet"


class OfflineTests(unittest.TestCase):
    def setUp(self):
        # An accidentally unmocked operational call must fail, never reach a host.
        self.guards = {}
        for target in ("subprocess.run", "subprocess.Popen", "socket.socket",
                       "socket.create_connection", "pwd.getpwnam", "os.chown",
                       "os.umask"):
            patcher = mock.patch(target, side_effect=AssertionError("unmocked host operation"))
            self.guards[target] = patcher.start()
            self.addCleanup(patcher.stop)


class DedicatedIdentityTests(OfflineTests):
    def account(self, name=stage.STAGE_USER, uid=973, gid=974, shell="/usr/sbin/nologin", home="/nonexistent"):
        return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid, pw_shell=shell, pw_dir=home)

    def group(self, name=stage.STAGE_USER, gid=974, members=()):
        return SimpleNamespace(gr_name=name, gr_gid=gid, gr_mem=list(members))

    def test_dedicated_identity(self):
        a=self.account()
        g=self.group()
        self.assertIs(stage.validate_identity(a,g,[a,self.account("xray",999,985)],[g]),a)

    def test_root_or_interactive_identity_is_rejected(self):
        for a in (self.account(uid=0), self.account(gid=0), self.account(shell="/bin/bash"),
                  self.account(home="/home/stage"), self.account(name="xray")):
            with self.subTest(account=a), self.assertRaises(RuntimeError):
                stage.validate_identity(a,self.group(gid=a.pw_gid),[a],[])

    def test_shared_identity_or_group_rejected(self):
        a=self.account()
        g=self.group()
        for accounts, groups, own_group in (
            ([a,self.account("other",973,44)], [g], g),
            ([a,self.account("other",123,974)], [g], g),
            ([a],[g,self.group("extra",123,[stage.STAGE_USER])],g),
            ([a],[g,self.group("alias",974)],g),
            ([a],[g],self.group(members=["other"])),
        ):
            with self.subTest(accounts=accounts,groups=groups), self.assertRaises(RuntimeError):
                stage.validate_identity(a,own_group,accounts,groups)


class NetworkValidationTests(OfflineTests):
    def test_rfc1918_ranges_and_allowed_prefix_boundaries(self):
        for prefix in range(24, 31):
            for base in ("10.0.0", "172.16.0", "172.31.255", "192.168.50"):
                with self.subTest(base=base, prefix=prefix):
                    addr, lan = stage.validate_network(f"{base}.1", f"{base}.0/{prefix}", "eth0")
                    self.assertIsInstance(addr, ipaddress.IPv4Address)
                    self.assertIsInstance(lan, ipaddress.IPv4Network)
                    self.assertIn(addr, lan)
                    self.assertEqual(lan.prefixlen, prefix)

    def test_network_broadcast_outside_and_wide_subnets_are_rejected(self):
        cases = [
            ("192.168.50.0", "192.168.50.0/24"),
            ("192.168.50.255", "192.168.50.0/24"),
            ("192.168.50.3", "192.168.50.0/30"),
            ("192.168.51.1", "192.168.50.0/24"),
            ("192.168.50.1", "192.168.50.1/24"),
            ("192.168.50.1", "192.168.50.0/23"),
            ("192.168.50.1", "192.168.50.0/31"),
            ("192.168.50.1", "192.168.50.1/32"),
            ("192.0.2.1", "192.0.2.0/24"),
            ("100.64.0.1", "100.64.0.0/24"),
            ("127.0.0.1", "127.0.0.0/24"),
            ("169.254.1.1", "169.254.1.0/24"),
            ("0.0.0.0", "0.0.0.0/24"),
            ("::1", "::/24"),
            ("::ffff:192.168.50.1", "192.168.50.0/24"),
        ]
        for listen, subnet in cases:
            with self.subTest(listen=listen, subnet=subnet):
                with self.assertRaises(ValueError) as error:
                    stage.validate_network(listen, subnet, "eth0")
                self.assertEqual(str(error.exception), NETWORK_ERROR)

    def test_malformed_missing_and_non_string_inputs_have_sanitized_errors(self):
        for bad in (None, True, 123, [], {}, "", "synthetic\nINJECTED", "192.168.050.1"):
            for listen, subnet in ((bad, "192.168.50.0/24"), ("192.168.50.1", bad)):
                with self.subTest(listen=listen, subnet=subnet):
                    with self.assertRaises(ValueError) as error:
                        stage.validate_network(listen, subnet, "eth0")
                    self.assertEqual(str(error.exception), NETWORK_ERROR)

    def test_only_exact_dedicated_interface_is_accepted(self):
        for interface in (None, "", "lo", "wlan0", "eth1", "eth0\n", 'eth0"; injected'):
            with self.subTest(interface=interface), self.assertRaises(ValueError):
                stage.validate_network("192.168.50.1", "192.168.50.0/24", interface)

    def test_invalid_cli_inputs_stop_before_host_inspection(self):
        for args in ([], ["--listen", "192.168.50.1"],
                     ["--listen", "synthetic\nINJECTED", "--lan", "192.168.50.0/24"]):
            with self.subTest(args=args), mock.patch("sys.argv", ["private_stage.py", *args]), \
                    mock.patch.object(stage.os, "geteuid", return_value=0), \
                    mock.patch.object(stage, "run") as run:
                with self.assertRaises(SystemExit) as error:
                    stage.main()
                self.assertEqual(str(error.exception), NETWORK_ERROR)
                run.assert_not_called()

    def test_dangling_stage_paths_are_not_owned_or_overwritten(self):
        for collision in ("directory", stage.SERVICE, stage.FIREWALL):
            with self.subTest(collision=collision), tempfile.TemporaryDirectory(dir=ROOT) as directory:
                root = Path(directory)
                stage_path, units = root / "stage", root / "units"
                units.mkdir()
                path = stage_path if collision == "directory" else units / collision
                path.symlink_to(root / "missing-target")
                address_info = json.dumps([{"addr_info": [{"local": PROFILE["address"]}]}])
                with mock.patch.object(stage, "P", stage_path), mock.patch.object(stage, "UNIT", units), \
                        mock.patch.object(stage.os, "geteuid", return_value=0), \
                        mock.patch.object(stage, "run", return_value=SimpleNamespace(stdout=address_info)) as run, \
                        mock.patch("sys.argv", ["private_stage.py", "--listen", PROFILE["address"],
                                                "--lan", "192.168.50.0/24"]):
                    with self.assertRaisesRegex(SystemExit, "Stage files already exist"):
                        stage.main()
                self.assertTrue(path.is_symlink())
                self.assertFalse((root / "missing-target").exists())
                self.assertFalse((stage_path / "deployment.marker").exists())
                run.assert_called_once_with("ip", "-j", "-4", "addr", "show", "dev", "eth0")


class ClientRenderingTests(OfflineTests):
    def test_client_is_loopback_only_and_requires_tls_server_verification(self):
        config = verify.client_config(PROFILE, 19080)
        json.dumps(config)  # The render is JSON data, with no file reads or commands.
        self.assertEqual(len(config["inbounds"]), 1)
        inbound = config["inbounds"][0]
        self.assertEqual((inbound["listen"], inbound["port"]), ("127.0.0.1", 19080))
        self.assertEqual(inbound["protocol"], "socks")
        self.assertEqual(len(config["outbounds"]), 1)  # No direct fallback outbound.
        outbound = config["outbounds"][0]
        self.assertEqual(outbound["protocol"], "vless")
        endpoint = outbound["settings"]["vnext"][0]
        self.assertEqual((endpoint["address"], endpoint["port"]), (PROFILE["address"], PROFILE["port"]))
        self.assertEqual(endpoint["users"][0]["id"], PROFILE["id"])
        self.assertEqual(outbound["streamSettings"]["security"], "tls")
        tls = outbound["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["minVersion"], "1.2")
        self.assertEqual(tls["serverName"], PROFILE["serverName"])
        self.assertFalse(tls.get("allowInsecure", False))
        self.assertEqual(tls["certificates"], [{"usage": "verify", "certificateFile": str(verify.P / "ca.crt")}])

    def test_negative_probe_overrides_do_not_mutate_profile_or_later_clients(self):
        profile = copy.deepcopy(PROFILE)
        config = verify.client_config(profile, 19080, user_id="00000000-0000-4000-8000-000000000002",
                                      hostname="wrong-stage.invalid", ca=Path("synthetic-untrusted-ca.crt"))
        outbound = config["outbounds"][0]
        self.assertEqual(outbound["settings"]["vnext"][0]["users"][0]["id"],
                         "00000000-0000-4000-8000-000000000002")
        tls = outbound["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["serverName"], "wrong-stage.invalid")
        self.assertEqual(tls["certificates"][0]["certificateFile"], "synthetic-untrusted-ca.crt")
        self.assertFalse(tls.get("allowInsecure", False))
        self.assertEqual(profile, PROFILE)
        fresh = verify.client_config(profile, 19081)
        self.assertEqual(fresh["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"], PROFILE["serverName"])


class CleanupBoundaryTests(OfflineTests):
    def test_missing_invalid_or_symlinked_marker_prevents_removal(self):
        for kind in ("missing", "invalid", "marker-symlink", "directory-symlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=ROOT) as directory:
                root = Path(directory)
                deployment = root / "stage"
                units = root / "units"
                deployment.mkdir()
                units.mkdir()
                marker = deployment / "deployment.marker"
                if kind == "invalid":
                    marker.write_text("synthetic-unowned-marker\n")
                elif kind == "marker-symlink":
                    target = root / "synthetic-marker"
                    target.write_text("familyvpn-stage-v1\n")
                    marker.symlink_to(target)
                elif kind == "directory-symlink":
                    marker.write_text("familyvpn-stage-v1\n")
                    link = root / "stage-link"
                    link.symlink_to(deployment, target_is_directory=True)
                    deployment = link
                with mock.patch.object(stage, "P", deployment), mock.patch.object(stage, "UNIT", units), \
                        mock.patch.object(stage, "run") as run:
                    with self.assertRaisesRegex(RuntimeError, "No verified stage marker"):
                        stage.cleanup()
                    run.assert_not_called()
                self.assertTrue(deployment.exists())


class StopSafetyTests(OfflineTests):
    def state(self, active="inactive", pid="0", control="0", load="loaded", group=""):
        return {"LoadState": load, "ActiveState": active, "MainPID": pid,
                "ControlPID": control, "ControlGroup": group}

    def test_active_or_uncertain_state_prevents_removal(self):
        for state in (self.state(active="active", pid="99"),
                      self.state(active="deactivating"),
                      self.state(control="9"),
                      self.state(load="error"),
                      self.state(group="/unexpected")):
            with self.subTest(state=state), self.assertRaisesRegex(RuntimeError, "keeping isolation"):
                stage.confirm_stopped(stage.SERVICE, state)

    def test_stop_error_prevents_any_later_cleanup_action(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            p=Path(directory)
            (p/"deployment.marker").write_text("familyvpn-stage-v1\n")
            with mock.patch.object(stage,"P",p), mock.patch.object(stage,"UNIT",p), \
                    mock.patch.object(stage,"stop_confirmed",side_effect=RuntimeError("stop failed")) as stop, \
                    mock.patch.object(stage,"run") as run:
                with self.assertRaisesRegex(RuntimeError,"stop failed"):
                    stage.cleanup()
                stop.assert_called_once_with(stage.SERVICE)
                run.assert_not_called()
                self.assertTrue((p/"deployment.marker").is_file())

    def test_stop_command_failure_never_reaches_confirmation(self):
        with mock.patch.object(stage,"service_state",return_value=self.state(active="active",pid="8")) as state, \
                mock.patch.object(stage,"run",side_effect=RuntimeError("stop error")) as run, \
                mock.patch.object(stage,"confirm_stopped") as confirm:
            with self.assertRaisesRegex(RuntimeError,"stop error"):
                stage.stop_confirmed(stage.SERVICE)
            run.assert_called_once_with("systemctl","stop",stage.SERVICE)
            state.assert_called_once()
            confirm.assert_not_called()

    def test_post_stop_state_is_required(self):
        with mock.patch.object(stage,"service_state",side_effect=[self.state(active="active",pid="8"), self.state(active="active",pid="8")]), \
                mock.patch.object(stage,"run"):
            with self.assertRaisesRegex(RuntimeError,"keeping isolation"):
                stage.stop_confirmed(stage.SERVICE)

    def test_missing_unit_with_zero_pids_is_safe_for_partial_install(self):
        with mock.patch.object(stage,"service_state",return_value=self.state(load="not-found")), \
                mock.patch.object(stage,"run") as run:
            stage.stop_confirmed(stage.SERVICE)
            run.assert_not_called()

    def test_incomplete_systemd_output_fails_closed(self):
        with mock.patch.object(stage,"run",return_value=SimpleNamespace(stdout="ActiveState=inactive\nMainPID=0\n")):
            with self.assertRaisesRegex(RuntimeError,"Incomplete systemd state"):
                stage.service_state(stage.SERVICE)


class VerificationFailureTests(OfflineTests):
    def test_non_root_verification_stops_before_any_host_access(self):
        with mock.patch.object(verify.os, "geteuid", return_value=1000), \
                mock.patch.object(verify, "run") as run, \
                mock.patch.object(Path, "read_text") as read:
            with self.assertRaisesRegex(RuntimeError, "Root required"):
                verify.main()
        run.assert_not_called()
        read.assert_not_called()
        self.guards["os.umask"].assert_not_called()

    def test_failed_service_or_firewall_check_cannot_print_pass_or_read_profile(self):
        for index, message in enumerate(("private stage is not active", "stage firewall unit is not active",
                                         "stage firewall table is missing")):
            results = [SimpleNamespace(returncode=0)] * index + [SimpleNamespace(returncode=1)]
            output = io.StringIO()
            with self.subTest(index=index), contextlib.redirect_stdout(output), \
                    mock.patch.object(verify.os, "geteuid", return_value=0), \
                    mock.patch.object(verify.os, "umask"), \
                    mock.patch.object(verify, "run", side_effect=results) as run, \
                    mock.patch.object(Path, "read_text") as read:
                with self.assertRaisesRegex(RuntimeError, message):
                    verify.main()
                self.assertEqual(run.call_count, index + 1)
                read.assert_not_called()
                self.assertEqual(output.getvalue(), "")

    def test_rejected_client_config_never_starts_a_process(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory, \
                mock.patch.object(verify, "port", return_value=19080), \
                mock.patch.object(verify, "run", return_value=SimpleNamespace(returncode=1)):
            with self.assertRaisesRegex(RuntimeError, "client config rejected"):
                with verify.client(PROFILE, directory, "synthetic"):
                    self.fail("rejected configuration yielded a client")
            self.assertEqual((Path(directory) / "synthetic.json").stat().st_mode & 0o777, 0o600)
        self.guards["subprocess.Popen"].assert_not_called()

    def test_temporary_client_is_reaped_when_a_probe_fails(self):
        for termination_times_out in (False, True):
            process = mock.Mock()
            process.poll.return_value = None
            if termination_times_out:
                process.wait.side_effect = [subprocess.TimeoutExpired("synthetic-client", 4), 0]
            with self.subTest(termination_times_out=termination_times_out), \
                    tempfile.TemporaryDirectory(dir=ROOT) as directory, \
                    mock.patch.object(verify, "port", return_value=19080), \
                    mock.patch.object(verify, "run", return_value=SimpleNamespace(returncode=0)), \
                    mock.patch.object(verify.subprocess, "Popen", return_value=process), \
                    mock.patch.object(verify.socket, "create_connection"):
                with self.assertRaisesRegex(RuntimeError, "synthetic probe failed"):
                    with verify.client(PROFILE, directory, "synthetic"):
                        raise RuntimeError("synthetic probe failed")
            process.terminate.assert_called_once_with()
            self.assertEqual(process.wait.call_args_list[0], mock.call(timeout=4))
            self.assertEqual(process.kill.call_count, int(termination_times_out))
            self.assertEqual(process.wait.call_count, 2 if termination_times_out else 1)

    def test_fragmented_socks_reads_and_eof(self):
        stream = mock.Mock()
        stream.recv.side_effect = [b"\x05", b"\x00"]
        self.assertEqual(verify.recvn(stream, 2), b"\x05\x00")
        stream.recv.side_effect = [b"\x05", b""]
        with self.assertRaisesRegex(RuntimeError, "unexpected SOCKS EOF"):
            verify.recvn(stream, 2)


if __name__ == "__main__":
    unittest.main()
