"""Synthetic-only tests: no nft executable, network, or live configuration."""

import copy
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import unittest
from unittest.mock import PropertyMock, patch

SPEC = importlib.util.spec_from_file_location(
    "bynet_wan_guard", Path(__file__).resolve().parents[1] / "scripts/bynet_wan_guard.py")
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


def fixture():
    return {"mode": "initial", "uid": 23456, "interface": "wan-test0",
            "hostname": "home.example", "initial_home": "192.0.2.1",
            "history": [], "history_exhausted": False, "now_ms": 20000,
            "reflectors": [
                {"source": "reflector-a", "address": "198.51.100.2", "observed_ms": 19000},
                {"source": "reflector-b", "address": "198.51.100.2", "observed_ms": 19000}],
            "resolvers": [
                {"source": "resolver-a", "answers": ["198.51.100.2"], "ad": True,
                 "qname": "home.example", "qtype": "A", "observed_ms": 19000},
                {"source": "resolver-b", "answers": ["198.51.100.2"], "ad": True,
                 "qname": "home.example", "qtype": "A", "observed_ms": 19000}]}


def synthetic_plan(request):
    # TEST-NET addresses are not global. Only this fixture harness overrides
    # classification; production validation has no test bypass or injectable flag.
    with patch.object(ipaddress.IPv4Address, "is_global", new_callable=PropertyMock,
                      return_value=True):
        return guard.plan(request)


class WanGuardTests(unittest.TestCase):
    def assert_closed(self, result):
        self.assertFalse(result["ready"])
        self.assertEqual(result["lease_ms"], 0)
        self.assertNotIn("add element inet bynet_wan_guard ready", result["batch"])
        self.assertIn("192.0.2.1", result["next_history"])

    def test_initial_scope_order_and_expiring_lease(self):
        result = synthetic_plan(fixture())
        lines = result["batch"].splitlines()
        self.assertTrue(result["ready"])
        self.assertEqual(result["lease_ms"], 5000)
        self.assertEqual(lines[0], "create table inet bynet_wan_guard")
        self.assertIn("type ifname; flags timeout; size 1;", lines[2])
        self.assertEqual(lines[5], 'add rule inet bynet_wan_guard output meta nfproto ipv4 meta skuid 23456 oifname "wan-test0" jump guarded')
        self.assertEqual(lines[6:9], [
            "add rule inet bynet_wan_guard guarded ip daddr @denied drop",
            "add rule inet bynet_wan_guard guarded oifname @ready return",
            "add rule inet bynet_wan_guard guarded drop"])
        self.assertEqual(lines[-1], 'add element inet bynet_wan_guard ready { "wan-test0" timeout 5000ms }')
        self.assertIn("192.0.2.1, 198.51.100.2", lines[-2])
        self.assertIn("policy accept;", lines[3])
        self.assertNotIn("ct state", result["batch"])
        self.assertNotIn("flush ruleset", result["batch"])
        self.assertNotIn("accept", "\n".join(lines[5:]))
        self.assertTrue(all("inet bynet_wan_guard " in line or
                            line == "create table inet bynet_wan_guard" for line in lines))

    def test_update_is_single_transaction_only_owned_sets(self):
        request = fixture()
        request.update(mode="update", history=["192.0.2.1", "203.0.113.3"])
        result = synthetic_plan(request)
        lines = result["batch"].splitlines()
        self.assertEqual(lines[:2], ["flush set inet bynet_wan_guard ready",
                                     "flush set inet bynet_wan_guard denied"])
        self.assertEqual(len(lines), 4)
        self.assertIn("203.0.113.3", result["next_history"])
        self.assertNotIn("rule", result["batch"])
        request["resolvers"] = []
        closed = synthetic_plan(request)
        self.assert_closed(closed)
        self.assertEqual(len(closed["batch"].splitlines()), 3)

    def test_mismatch_retains_all_observed_addresses(self):
        request = fixture()
        request["reflectors"][0]["address"] = "203.0.113.9"
        result = synthetic_plan(request)
        self.assert_closed(result)
        self.assertIn("no_consensus", result["reasons"])
        self.assertEqual(result["next_history"], ["192.0.2.1", "198.51.100.2", "203.0.113.9"])

    def test_freshness_boundary_and_remaining_lifetime(self):
        for observed, reason in [(10000, "stale_proof"), (9999, "stale_proof"),
                                 (20001, "future_proof"), (True, "malformed_proof")]:
            with self.subTest(observed=observed):
                request = fixture()
                request["reflectors"][0]["observed_ms"] = observed
                result = synthetic_plan(request)
                self.assert_closed(result)
                self.assertIn(reason, result["reasons"])
        request = fixture()
        request["resolvers"][1]["observed_ms"] = 10001
        result = synthetic_plan(request)
        self.assertEqual(result["lease_ms"], 1)
        self.assertIn("timeout 1ms", result["batch"])

    def test_dns_requires_exact_singleton_ad_true_and_question(self):
        for key, value in [("ad", False), ("ad", 1), ("ad", "true"),
                           ("qname", "wrong.example"), ("qtype", "AAAA"),
                           ("answers", []), ("answers", "198.51.100.2"),
                           ("answers", ["198.51.100.2", "203.0.113.9"])]:
            with self.subTest(key=key, value=value):
                request = fixture()
                request["resolvers"][0][key] = value
                self.assert_closed(synthetic_plan(request))

    def test_independent_source_ids_required(self):
        request = fixture()
        request["reflectors"][1]["source"] = "reflector-a"
        result = synthetic_plan(request)
        self.assert_closed(result)
        self.assertIn("non_independent_sources", result["reasons"])

    def test_malformed_proof_closes_without_losing_history(self):
        for bad in [None, {}, [], [None, None], [fixture()["reflectors"][0]] * 3]:
            request = fixture()
            request["reflectors"] = bad
            self.assert_closed(synthetic_plan(request))
        for key, value in [("address", "$(bad)"), ("source", "bad\nsource"),
                           ("observed_ms", float("nan")), ("unexpected", True)]:
            request = fixture()
            request["reflectors"][0][key] = value
            self.assert_closed(synthetic_plan(request))

    def test_real_validator_rejects_non_global_and_malformed_ipv4(self):
        for value in ["192.0.2.1", "198.51.100.2", "203.0.113.1", "127.0.0.1",
                      "10.0.0.1", "100.64.0.1", "169.254.1.1", "224.0.0.1",
                      "240.0.0.1", "0.0.0.0", "255.255.255.255", "::1",
                      "192.000.2.1", "192.0.2.1/32", "192.0.2.1\n", 123, None]:
            with self.subTest(value=value), self.assertRaises(guard.ValidationError):
                guard._public_ipv4(value)

    def test_scope_and_trusted_input_rejection(self):
        for key, value in [("uid", 0), ("uid", True), ("uid", "23456"),
                           ("uid", 2**32 - 1), ("interface", "lo"),
                           ("interface", "wan0\"; drop"), ("interface", "*"),
                           ("interface", "a" * 16), ("hostname", "x;bad.example"),
                           ("now_ms", -1), ("now_ms", 1.5),
                           ("history", ["192.0.2.1"] * 2),
                           ("history_exhausted", 0), ("mode", "execute")]:
            with self.subTest(key=key, value=value):
                request = fixture()
                request[key] = value
                with self.assertRaises(guard.ValidationError):
                    synthetic_plan(request)
        request = fixture()
        request["mode"] = "update"
        with self.assertRaises(guard.ValidationError):
            synthetic_plan(request)

    def test_capacity_never_evicts_and_latches_closed(self):
        request = fixture()
        request.update(mode="update", history=[f"192.0.2.{n}" for n in range(1, 65)])
        result = synthetic_plan(request)
        self.assert_closed(result)
        self.assertEqual(result["next_history"], request["history"])
        self.assertTrue(result["next_history_exhausted"])
        request["history_exhausted"] = result["next_history_exhausted"]
        for record in request["reflectors"]:
            record["address"] = "192.0.2.1"
        for record in request["resolvers"]:
            record["answers"] = ["192.0.2.1"]
        self.assert_closed(synthetic_plan(request))
        request["history"].append("192.0.2.65")
        with self.assertRaises(guard.ValidationError):
            synthetic_plan(request)

    def test_determinism_and_no_input_mutation(self):
        request = fixture()
        before = copy.deepcopy(request)
        first = synthetic_plan(request)
        self.assertEqual(request, before)
        request["reflectors"].reverse()
        request["resolvers"].reverse()
        self.assertEqual(first, synthetic_plan(request))

    def test_cli_redaction_size_duplicate_fields_and_render(self):
        def run(data, args=()):
            stdin = io.TextIOWrapper(io.BytesIO(data))
            output = io.StringIO()
            with patch.object(guard.sys, "stdin", stdin), patch.object(guard.sys, "stdout", output):
                status = guard.main(args)
            return status, json.loads(output.getvalue())
        with patch.object(ipaddress.IPv4Address, "is_global", new_callable=PropertyMock,
                          return_value=True):
            raw = json.dumps(fixture()).encode()
            status, result = run(raw)
            self.assertEqual(status, 0)
            self.assertNotIn("192.0.2", json.dumps(result))
            self.assertNotIn("batch", result)
            self.assertIn("batch", run(raw, ["--render"])[1])
        for raw in [b'{"uid":1,"uid":2}', b"x" * (guard.MAX_INPUT_BYTES + 1),
                    b"not-json", b"\xff"]:
            status, result = run(raw)
            self.assertEqual(status, 2)
            self.assertEqual(result, {"ok": False, "error": "invalid_input", "batch": None})


if __name__ == "__main__":
    unittest.main()
