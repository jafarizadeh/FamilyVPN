"""Synthetic subprocess responses only; never contact the live public host."""
import datetime as dt
import json
import subprocess
import unittest
from unittest import mock
from scripts import bynet_external_probe as probe

HOST = "vpn.example.test"


def reply(status, verify=0, rc=0):
    return subprocess.CompletedProcess([], rc, f"{status:03d} {verify}\n".encode(), b"")


class ExternalProbeTests(unittest.TestCase):
    def test_exact_boundary_and_no_proxy_or_redirects(self):
        run = mock.Mock(side_effect=[reply(c) for _, _, c in probe.CHECKS])
        result = probe.observe(HOST, run=run, now=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        self.assertEqual(result["health"], "ok")
        self.assertFalse(result["external_vantage_verified"])
        self.assertEqual(run.call_count, 5)
        for call, (_, path, _) in zip(run.call_args_list, probe.CHECKS):
            cmd = call.args[0]
            self.assertEqual(cmd[:2], ["/usr/bin/curl", "--disable"])
            self.assertEqual(cmd[-1], "https://" + HOST + path)
            self.assertIn("--noproxy", cmd)
            self.assertIn("--proto", cmd)
            self.assertNotIn("--location", cmd)
            self.assertNotIn("--insecure", cmd)
            self.assertNotIn("--header", cmd)
            self.assertEqual(call.kwargs["timeout"], 10)
            self.assertEqual(call.kwargs["env"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertNotIn(HOST, json.dumps(result))

    def test_public_admin_or_profile_is_failure(self):
        for index in (2, 3, 4):
            replies = [reply(c) for _, _, c in probe.CHECKS]
            replies[index] = reply(200)
            result = probe.observe(HOST, run=mock.Mock(side_effect=replies))
            self.assertEqual(result["health"], "failed")

    def test_redirect_is_failure(self):
        result = probe.probe(HOST, "/app/", 200, run=mock.Mock(return_value=reply(302)))
        self.assertEqual(result, {"result": "unexpected_status", "http_status": 302})

    def test_tls_and_network_failures(self):
        for code, reason in ((6, "dns_failed"), (7, "connect_failed"),
                             (28, "timeout"), (35, "tls_failed"), (60, "tls_untrusted"),
                             (63, "response_bound")):
            result = probe.probe(HOST, "/app/", 200, run=mock.Mock(return_value=reply(0, rc=code)))
            self.assertEqual(result, {"result": reason, "http_status": None})
        self.assertEqual(probe.probe(HOST, "/app/", 200, run=mock.Mock(return_value=reply(200, 1)))["result"], "tls_untrusted")

    def test_exception_and_malformed_output_redacted(self):
        for err, expected in ((OSError("private"), "probe_unavailable"),
                              (subprocess.TimeoutExpired("private", 10), "timeout")):
            r = probe.probe(HOST, "/app/", 200, run=mock.Mock(side_effect=err))
            self.assertEqual(r["result"], expected)
            self.assertNotIn("private", json.dumps(r))
        for output in (b"secret", b"200 0\nsecret", b"000 0", b"\xff"):
            r = probe.probe(HOST, "/app/", 200, run=mock.Mock(return_value=subprocess.CompletedProcess([], 0, output, b"")))
            self.assertEqual(r["result"], "invalid_probe_result")

    def test_invalid_host_and_path_never_executes(self):
        run = mock.Mock()
        for host in ("127.0.0.1", "localhost", "-bad.test", "https://vpn.test",
                     "vpn.test:443", "user@vpn.test", "vpn.test/path", "vpn.test?x=1",
                     "vpn.test\n", "VPN.test", "a..test", "a.test.", "1.2.3.4", "a.123"):
            self.assertEqual(probe.observe(host, run=run)["health"], "invalid_input")
        self.assertEqual(probe.probe(HOST, "/v1/admin/secrets", 200, run=run)["result"], "invalid_input")
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
