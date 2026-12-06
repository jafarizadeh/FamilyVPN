"""Offline only: synthetic DNS/certificates and mocked process/socket boundaries."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bynet_domain_monitor", ROOT / "scripts/bynet_domain_monitor.py")
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)
HOST = "monitor.example.test"
NOW = 1800000000
BOOT_AGE_US = 40 * 3600 * 1_000_000
SECRET = "synthetic-secret-token=https://example.test/?token=DO-NOT-EMIT"
LOCAL = ("192.168.50.10", 8443)


def dns_text(addresses=("192.0.2.10",), flags="qr rd ra ad", status="NOERROR"):
    return (f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 123\n"
            f";; flags: {flags}; QUERY: 1, ANSWER: 1\n" +
            "".join(f"{HOST}. 300 IN A {address}\n" for address in addresses))


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Fail closed if a test accidentally reaches a real external boundary.
        self.addCleanup(patch.stopall)
        self.process = patch.object(m.subprocess, "Popen", side_effect=AssertionError("no subprocess probes")).start()
        self.socket = patch.object(m.socket, "socket", side_effect=AssertionError("no network")).start()
        self.command = patch.object(m, "bounded_command", side_effect=self.command_output).start()
        self.monotonic_ns = patch.object(m.time, "monotonic_ns", return_value=BOOT_AGE_US * 1000).start()
        self.backup_properties = {
            "LoadState": "loaded", "ActiveState": "inactive", "Result": "success",
            "ExecMainStatus": "0", "ExecMainExitTimestampMonotonic": str(BOOT_AGE_US - 1_000_000),
        }
        self.https = patch.object(m, "https_probe", return_value=(200, NOW + 60 * 86400)).start()

    def command_output(self, args):
        if args[0] == "/usr/bin/dig":
            return dns_text()
        unit = args[4]
        if unit == m.BACKUP_SERVICE:
            return "".join(f"{key}={value}\n" for key, value in self.backup_properties.items())
        if unit == m.RENEW_SERVICE:
            return ("LoadState=loaded\nActiveState=inactive\nResult=success\n"
                    "ExecMainStatus=0\nExecMainStartTimestampMonotonic=1000000\n")
        return "LoadState=loaded\nActiveState=active\n"

    def run_monitor(self, local_gateway=None):
        return m.monitor(HOST, self.temp.name, NOW, local_gateway)

    def assert_private(self, report):
        encoded = json.dumps(report)
        self.assertLessEqual(len(encoded), m.MAX_JSON)
        for forbidden in (HOST, LOCAL[0], "192.0.2.", "198.51.100.", *m.RESOLVERS, SECRET, "DO-NOT-EMIT"):
            self.assertNotIn(forbidden, encoded)

    def test_good_and_exact_read_only_commands(self):
        result = self.run_monitor()
        self.assertEqual((result["health"], result["severity_code"]), ("ok", 0))
        self.assertEqual(result["checks"]["renewal"]["code"], "renewal_command_succeeded")
        self.assertEqual(result["transition"]["health"], "initial")
        self.assertEqual(result["timestamp"], "2027-01-15T08:00:00+00:00")
        calls = [call.args[0] for call in self.command.call_args_list]
        self.assertEqual(len(calls), 11)
        self.assertIn(["/usr/bin/systemctl", "--system", "--no-pager", "show", m.BACKUP_TIMER,
                       "--property=LoadState,ActiveState"], calls)
        self.assertIn(["/usr/bin/systemctl", "--system", "--no-pager", "show", m.BACKUP_SERVICE,
                       "--property=LoadState,ActiveState,Result,ExecMainStatus,ExecMainExitTimestampMonotonic"], calls)
        self.assertEqual(result["checks"]["backup"], m.check("backup_command_succeeded_recently"))
        for args in calls[:2]:
            for flag in ("-r", "+dnssec", "+adflag", "+nocdflag", "+time=2", "+tries=1"):
                self.assertIn(flag, args)
        for args in calls[2:]:
            self.assertEqual(args[:4], ["/usr/bin/systemctl", "--system", "--no-pager", "show"])
        self.https.assert_called_once_with(HOST, "192.0.2.10")
        self.assertNotIn("wan_https", result["checks"])
        self.assert_private(result)

    def test_local_mode_cli_and_backwards_compatible_state(self):
        self.run_monitor()
        self.https.reset_mock()
        with contextlib.redirect_stdout(io.StringIO()) as out, patch.object(m.time, "time", return_value=NOW):
            code = m.main(["--host", HOST, "--state-dir", self.temp.name,
                           "--local-gateway", "192.168.50.10:8443"])
        result = json.loads(out.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(result["health"], "ok")
        self.assertEqual(result["checks"]["dns"], m.check("dns_validated"))
        self.assertEqual(result["checks"]["https"], m.check("local_https_ok"))
        self.assertEqual(result["checks"]["wan_https"], m.check("not_tested", "warning"))
        self.assertEqual(result["transition"]["health"], "unchanged")
        self.https.assert_called_once_with(HOST, *LOCAL)
        self.assert_private(result)
        state = json.loads((Path(self.temp.name) / "status.json").read_text())
        self.assertEqual(set(state), {"health", "severity", "expiry"})
        self.assertEqual(self.run_monitor()["transition"]["previous_severity"], "warning")

    def test_local_probe_runs_despite_dns_failure_or_mismatch(self):
        for answer, expected in ((dns_text(flags="qr rd ra"), "dns_validation_failed"),
                                 (dns_text(("198.51.100.10",)), "dns_mismatch")):
            with self.subTest(expected=expected):
                self.command.side_effect = lambda args: answer if "@8.8.8.8" in args else self.command_output(args)
                self.https.reset_mock()
                result = self.run_monitor(LOCAL)
                self.assertEqual(result["checks"]["dns"], m.check(expected, "critical"))
                self.assertEqual(result["checks"]["https"], m.check("local_https_ok"))
                self.assertEqual(result["health"], "critical")
                self.https.assert_called_once_with(HOST, *LOCAL)

    def test_local_errors_never_fall_back_to_public_address(self):
        for error, expected in ((ssl.SSLCertVerificationError(SECRET), "local_tls_untrusted"),
                                (TimeoutError(SECRET), "local_https_failed")):
            with self.subTest(expected=expected):
                self.https.reset_mock()
                self.https.side_effect = error
                result = self.run_monitor(LOCAL)
                self.assertEqual(result["checks"]["https"], m.check(expected, "critical"))
                self.assertEqual(result["expiry"]["code"], "unknown")
                self.https.assert_called_once_with(HOST, *LOCAL)
                self.assert_private(result)
        self.command.side_effect = RuntimeError(SECRET)
        result = self.run_monitor(LOCAL)
        self.assertEqual(result["checks"]["dns"]["code"], "dns_validation_failed")
        self.assertEqual(result["checks"]["https"]["code"], "local_https_failed")

    def test_local_exact_status_and_leaf_expiry(self):
        for status in (200, 201, 204, 301, 302, 401, 404, 500):
            self.https.return_value = (status, NOW + 7 * 86400)
            result = self.run_monitor(LOCAL)
            self.assertEqual(result["checks"]["https"]["code"],
                             "local_https_ok" if status == 200 else "local_https_status_failed")
            self.assertEqual(result["health"], "ok" if status == 200 else "critical")
            self.assertEqual(result["expiry"]["code"], "within_7_days")
        self.https.return_value = (200, NOW)
        self.assertEqual(self.run_monitor(LOCAL)["checks"]["https"], m.check("local_tls_expired", "critical"))

    def test_local_gateway_validation_and_dry_run(self):
        for value in ("10.0.0.1:1024", "172.16.0.1:65535", "172.31.255.254:8443",
                      "192.168.50.10:8443"):
            address, port = value.split(":")
            self.assertEqual(m.validate_local_gateway(value), (address, int(port)))
        for value in ("", "192.168.50.10", "192.168.50.10:443", "10.0.0.1:1023",
                      "10.0.0.1:65536", "10.0.0.1:-8443", "10.0.0.1:+8443",
                      "10.0.0.1:8.443", "10.0.0.1:８４４３", "10.0.0.1:8443\n",
                      " 10.0.0.1:8443", "010.0.0.1:8443", "10.0.0.256:8443",
                      "172.15.255.255:8443", "172.32.0.1:8443", "192.169.0.1:8443",
                      "127.0.0.1:8443", "0.0.0.0:8443", "169.254.1.1:8443",
                      "100.64.0.1:8443", "192.0.2.10:8443", "224.0.0.1:8443",
                      "[fd00::1]:8443", "::1:8443", "gateway.example.test:8443",
                      "https://10.0.0.1:8443", "10.0.0.1:8443/app/", "/tmp/socket"):
            with self.subTest(value=value):
                with self.assertRaises(m.ProbeError):
                    m.validate_local_gateway(value)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(m.main(["--host", HOST, "--state-dir", self.temp.name,
                                             "--local-gateway", value]), 2)
                self.assertEqual(json.loads(out.getvalue())["checks"]["monitor"]["code"], "invalid_configuration")
                self.assert_private(json.loads(out.getvalue()))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m.main(["--host", HOST, "--state-dir", self.temp.name,
                                     "--local-gateway", "192.168.50.10:8443", "--dry-run"]), 1)
        self.assertEqual(json.loads(out.getvalue())["health"], "unknown")
        self.command.assert_not_called()
        self.https.assert_not_called()
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_dnssec_failures(self):
        for answer in (dns_text(flags="qr rd ra"), dns_text(status="SERVFAIL"),
                       dns_text(status="NXDOMAIN"), dns_text(flags="qr ad tc"),
                       dns_text(flags="qr ad cd"), dns_text(addresses=()),
                       dns_text().replace("IN A", "IN CNAME")):
            with self.subTest(answer=answer):
                self.command.side_effect = lambda args: answer if args[0].endswith("dig") else self.command_output(args)
                self.https.reset_mock()
                result = self.run_monitor()
                self.assertEqual(result["checks"]["dns"]["code"], "dns_validation_failed")
                self.assertEqual(result["health"], "critical")
                self.https.assert_not_called()

    def test_dns_exact_sets_and_mismatch(self):
        def replies(args):
            if args[0].endswith("dig"):
                return dns_text(("192.0.2.10", "192.0.2.11") if "@1.1.1.1" in args
                                else ("192.0.2.11", "192.0.2.10", "192.0.2.10"))
            return self.command_output(args)
        self.command.side_effect = replies
        self.assertEqual(self.run_monitor()["checks"]["dns"]["code"], "dns_validated")
        self.command.side_effect = lambda args: dns_text(("198.51.100.10",)) if "@8.8.8.8" in args else self.command_output(args)
        self.https.reset_mock()
        result = self.run_monitor()
        self.assertEqual(result["checks"]["dns"]["code"], "dns_mismatch")
        self.https.assert_not_called()
        self.assert_private(result)

    def test_untrusted_tls_and_exception_redaction(self):
        for error, code in ((ssl.SSLCertVerificationError(SECRET), "tls_untrusted"),
                            (TimeoutError(SECRET), "https_failed")):
            self.https.side_effect = error
            result = self.run_monitor()
            self.assertEqual(result["checks"]["https"]["code"], code)
            self.assertEqual(result["health"], "critical")
            self.assert_private(result)

    def test_http_status_redirects_are_failures(self):
        for status in (301, 302, 401, 404, 500):
            self.https.return_value = (status, NOW + 60 * 86400)
            self.assertEqual(self.run_monitor()["checks"]["https"]["code"], "https_status_failed")

    def test_expiration_thresholds_separate_from_health(self):
        for days, expected in ((31, "over_30_days"), (30, "within_30_days"),
                               (14.001, "within_30_days"), (14, "within_14_days"),
                               (7.001, "within_14_days"), (7, "within_7_days"),
                               (1.001, "within_7_days"), (1, "within_1_day"),
                               (0.01, "within_1_day"), (0, "expired")):
            with self.subTest(days=days):
                self.https.return_value = (200, NOW + days * 86400)
                result = self.run_monitor()
                self.assertEqual(result["expiry"]["code"], expected)
                self.assertEqual(result["health"], "critical" if days == 0 else "ok")
                self.assertEqual(result["severity_code"], 2 if days == 0 else 1 if days <= 30 else 0)
        self.command.side_effect = lambda args: "LoadState=loaded\nActiveState=failed\n" if m.SERVICES[0] in args else self.command_output(args)
        self.https.return_value = (200, NOW + 7 * 86400)
        result = self.run_monitor()
        self.assertEqual(result["health"], "critical")
        self.assertEqual(result["expiry"]["code"], "within_7_days")

    def test_service_and_timer_failures(self):
        for unit in (*m.SERVICES, m.RENEW_TIMER, m.BACKUP_TIMER):
            with self.subTest(unit=unit):
                self.command.side_effect = lambda args: "LoadState=loaded\nActiveState=inactive\n" if unit in args else self.command_output(args)
                self.assertEqual(self.run_monitor()["checks"][unit]["severity"], "critical")

    def test_backup_age_boundary_and_recovery(self):
        field = "ExecMainExitTimestampMonotonic"
        threshold = BOOT_AGE_US - 36 * 3600 * 1_000_000
        self.backup_properties[field] = str(threshold)
        self.assertEqual(self.run_monitor()["checks"]["backup"], m.check("backup_command_succeeded_recently"))
        self.backup_properties[field] = str(threshold - 1)
        result = self.run_monitor()
        self.assertEqual(result["checks"]["backup"], m.check("backup_completion_stale", "critical"))
        self.assertEqual(result["transition"]["health"], "failure")
        self.backup_properties[field] = str(BOOT_AGE_US)
        self.assertEqual(self.run_monitor()["transition"]["health"], "recovery")

    def test_backup_no_retained_completion_across_boot_grace(self):
        self.backup_properties["ExecMainExitTimestampMonotonic"] = "0"
        self.monotonic_ns.return_value = m.BACKUP_MAX_AGE_US * 1000
        self.assertEqual(self.run_monitor()["checks"]["backup"], m.check("backup_no_recorded_completion", "warning"))
        self.monotonic_ns.return_value += 1000
        self.assertEqual(self.run_monitor()["checks"]["backup"], m.check("backup_no_recorded_completion", "critical"))

    def test_backup_last_result_and_unavailable_metadata(self):
        defaults = self.backup_properties.copy()
        for field, value, code, severity in (
            ("Result", "timeout", "backup_command_failed", "critical"),
            ("ExecMainStatus", "1", "backup_command_failed", "critical"),
            ("ActiveState", "activating", "backup_running", "warning"),
            ("ActiveState", "active", "backup_state_unexpected", "critical"),
            ("LoadState", "not-found", "backup_missing", "critical"),
            ("ExecMainExitTimestampMonotonic", str(BOOT_AGE_US + 1), "backup_check_unavailable", "critical"),
            ("ExecMainExitTimestampMonotonic", SECRET, "backup_check_unavailable", "critical"),
        ):
            with self.subTest(field=field, code=code):
                self.backup_properties = {**defaults, field: value}
                result = self.run_monitor()
                self.assertEqual(result["checks"]["backup"], m.check(code, severity))
                self.assert_private(result)
        del self.backup_properties["ExecMainStatus"]
        self.assertEqual(self.run_monitor()["checks"]["backup"], m.check("backup_check_unavailable", "critical"))

    def test_renewal_never_run_failed_running_and_unavailable(self):
        for replacement, expected, severity in (
            (("1000000", "0"), "renewal_never_run", "warning"),
            (("Result=success", "Result=exit-code"), "renewal_command_failed", "critical"),
            (("ExecMainStatus=0", "ExecMainStatus=1"), "renewal_command_failed", "critical"),
            (("ActiveState=inactive", "ActiveState=activating"), "renewal_running", "warning"),
            (("LoadState=loaded", "LoadState=not-found"), "renewal_missing", "critical"),
        ):
            with self.subTest(expected=expected):
                self.command.side_effect = lambda args: self.command_output(args).replace(*replacement) if m.RENEW_SERVICE in args else self.command_output(args)
                self.assertEqual(self.run_monitor()["checks"]["renewal"], m.check(expected, severity))

    def test_state_failure_recovery_and_warning_transitions(self):
        self.assertEqual(self.run_monitor()["transition"]["health"], "initial")
        self.https.side_effect = OSError(SECRET)
        self.assertEqual(self.run_monitor()["transition"]["health"], "failure")
        self.assertEqual(self.run_monitor()["transition"]["health"], "unchanged")
        self.https.side_effect = None
        self.assertEqual(self.run_monitor()["transition"]["health"], "recovery")
        self.https.return_value = (200, NOW + 14 * 86400)
        result = self.run_monitor()
        self.assertTrue(result["transition"]["expiry_changed"])
        self.assertEqual(result["transition"]["previous_severity"], "ok")
        self.assertEqual(result["transition"]["health"], "unchanged")
        state = Path(self.temp.name) / "status.json"
        self.assertEqual(state.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(Path(self.temp.name).iterdir()), [state])
        self.assert_private(json.loads(state.read_text()))

    def test_atomic_write_failure_preserves_previous_state(self):
        self.run_monitor()
        state = Path(self.temp.name) / "status.json"
        old = state.read_bytes()
        with patch.object(m.os, "replace", side_effect=OSError(SECRET)):
            result = self.run_monitor()
        self.assertEqual(state.read_bytes(), old)
        self.assertEqual(result["checks"]["state"]["code"], "state_write_failed")
        self.assertEqual(list(Path(self.temp.name).iterdir()), [state])
        self.assert_private(result)

    def test_corrupt_oversized_and_symlink_state(self):
        state = Path(self.temp.name) / "status.json"
        for content in (SECRET, "x" * (m.MAX_JSON + 1), '{"health":"' + SECRET + '"}'):
            state.write_text(content)
            state.chmod(0o600)
            result = self.run_monitor()
            self.assertEqual(result["checks"]["state"]["code"], "state_read_failed")
            self.assert_private(result)
        target = Path(self.temp.name) / "synthetic-target"
        target.write_text(SECRET)
        state.unlink()
        state.symlink_to(target)
        result = self.run_monitor()
        self.assertEqual(result["checks"]["state"]["code"], "state_read_failed")
        self.assertEqual(target.read_text(), SECRET)

    def test_single_bounded_json_stdout_no_stderr(self):
        self.command.side_effect = RuntimeError(SECRET * 10000)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), patch.object(m.time, "time", return_value=NOW):
            code = m.main(["--host", HOST, "--state-dir", self.temp.name])
        self.assertEqual(code, 2)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        self.assert_private(json.loads(out.getvalue()))

    def test_invalid_inputs_and_dry_run_never_probe(self):
        for argv in (["--host", SECRET], ["--host", "127.0.0.1", "--state-dir", self.temp.name],
                     ["--host", "-invalid.example", "--state-dir", self.temp.name],
                     ["--host", HOST, "--state-dir", "relative"],
                     ["--host", HOST, "--state-dir", self.temp.name, "--dry-run"]):
            with self.subTest(argv=argv), contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                m.main(argv)
                self.assert_private(json.loads(out.getvalue()))
                self.assertEqual(err.getvalue(), "")
        self.command.assert_not_called()
        self.https.assert_not_called()
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_state_unavailable_or_locked_never_probes(self):
        directory = os.open(self.temp.name, os.O_RDONLY | os.O_DIRECTORY)
        try:
            m.fcntl.flock(directory, m.fcntl.LOCK_EX | m.fcntl.LOCK_NB)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(m.main(["--host", HOST, "--state-dir", self.temp.name]), 2)
            self.assertEqual(json.loads(out.getvalue())["checks"]["monitor"]["code"], "monitor_state_unavailable")
        finally:
            os.close(directory)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            m.main(["--host", HOST, "--state-dir", self.temp.name + "/missing"])
        self.assert_private(json.loads(out.getvalue()))
        self.command.assert_not_called()
        self.https.assert_not_called()

    def test_host_validation(self):
        self.assertEqual(m.validate_host("MONITOR.EXAMPLE.TEST"), HOST)
        for host in ("", "localhost", "127.0.0.1", "::1", "example.test.",
                     "https://example.test/", "example.test?token=synthetic", "foo_bar.test",
                     "example.test\n", "éxample.test", "a" * 64 + ".test", "-x.test"):
            with self.subTest(host=host), self.assertRaises(m.ProbeError):
                m.validate_host(host)


class TransportTests(unittest.TestCase):
    def test_local_transport_uses_system_trust_and_public_hostname(self):
        with patch.object(m.socket, "socket") as sock, patch.object(m.socket, "getaddrinfo") as lookup:
            conn = m.PinnedHTTPSConnection(HOST, *LOCAL)
            self.assertTrue(conn._context.check_hostname)
            self.assertEqual(conn._context.verify_mode, ssl.CERT_REQUIRED)
            with patch.object(conn._context, "wrap_socket") as wrap:
                conn.connect()
                sock.return_value.connect.assert_called_once_with(LOCAL)
                wrap.assert_called_once_with(sock.return_value, server_hostname=HOST)
                lookup.assert_not_called()
                conn.close()

    def test_verified_context_and_numeric_connect_preserve_sni(self):
        with patch.object(m.ssl, "create_default_context") as context, patch.object(m.socket, "socket") as sock:
            conn = m.PinnedHTTPSConnection(HOST, "192.0.2.10")
            conn.connect()
            context.assert_called_once_with()
            sock.return_value.settimeout.assert_called_once_with(m.TIMEOUT)
            sock.return_value.connect.assert_called_once_with(("192.0.2.10", 443))
            context.return_value.wrap_socket.assert_called_once_with(sock.return_value, server_hostname=HOST)
            conn.close()

    def test_get_only_app_no_body_and_wall_clock_watchdog(self):
        with patch.object(m, "PinnedHTTPSConnection") as cls, patch.object(m.threading, "Timer") as timer:
            conn = cls.return_value
            conn.sock.getpeercert.return_value = {"notAfter": "Jan 15 08:00:00 2027 GMT"}
            response = conn.getresponse.return_value
            response.status = 200
            self.assertEqual(m.https_probe(HOST, *LOCAL), (200, NOW))
            cls.assert_called_once_with(HOST, *LOCAL)
            conn.request.assert_called_once_with("GET", "/app/", headers={"Host": HOST, "Connection": "close", "Accept": "text/html"})
            response.read.assert_not_called()
            timer.assert_called_once()
            self.assertEqual(timer.call_args.args[0], m.TIMEOUT)
            timer.call_args.args[1]()
            conn.sock.shutdown.assert_called_once()
            timer.return_value.start.assert_called_once()
            timer.return_value.cancel.assert_called_once()
            conn.close.assert_called_once()

    def test_tls_failure_closes_connection_without_http(self):
        with patch.object(m, "PinnedHTTPSConnection") as cls:
            conn = cls.return_value
            conn.connect.side_effect = ssl.SSLCertVerificationError(SECRET)
            with self.assertRaises(ssl.SSLCertVerificationError):
                m.https_probe(HOST, "192.0.2.10")
            conn.request.assert_not_called()
            conn.close.assert_called_once()

    def command_mocks(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        popen = stack.enter_context(patch.object(m.subprocess, "Popen"))
        selector = stack.enter_context(patch.object(m.selectors, "DefaultSelector"))
        reader = stack.enter_context(patch.object(m.os, "read"))
        proc = popen.return_value.__enter__.return_value
        proc.wait.return_value = 0
        proc.poll.return_value = None
        selector.return_value.__enter__.return_value.select.return_value = [object()]
        return proc, popen, selector.return_value.__enter__.return_value, reader

    def test_command_capture_timeout_overflow_and_nonzero(self):
        proc, popen, selector, reader = self.command_mocks()
        reader.side_effect = [b"safe", b""]
        self.assertEqual(m.bounded_command(["/usr/bin/dig"]), "safe")
        self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertNotIn("shell", popen.call_args.kwargs)
        reader.side_effect = [b"x" * 4096] * 5
        with self.assertRaises(m.ProbeError):
            m.bounded_command(["/usr/bin/dig"])
        proc.kill.assert_called()
        selector.select.return_value = []
        with self.assertRaises(m.ProbeError):
            m.bounded_command(["/usr/bin/dig"])
        selector.select.return_value = [object()]
        reader.side_effect = [b""]
        proc.wait.return_value = 1
        with self.assertRaises(m.ProbeError):
            m.bounded_command(["/usr/bin/dig"])
        self.assertTrue(all(call.args[0] <= m.TIMEOUT for call in selector.select.call_args_list))


if __name__ == "__main__":
    unittest.main()
