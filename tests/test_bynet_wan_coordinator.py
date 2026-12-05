"""Deterministic synthetic callbacks only; no network, nft, or live files."""

import copy
import io
import ipaddress
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError
from unittest.mock import PropertyMock, patch

from scripts import bynet_wan_coordinator as coordinator


class Harness:
    def __init__(self, history=None, exhausted=False):
        self.now = 10000
        self.scope = coordinator.Scope(23456, "wan-test0", "home.example", "192.0.2.1")
        self.history = coordinator.History(tuple(history or ["192.0.2.1"]), exhausted)
        self.events, self.batches, self.saved = [], [], []
        self.installed = False
        self.match = True
        self.persist_ok = self.apply_ok = True
        self.persist_delay = self.verify_delay = self.apply_delay = 0
        self.expiry = None
        self.receipt = None
        self.c = coordinator.Coordinator(
            self.scope, self.history, observe=self.observe, clock=lambda: self.now,
            persist=self.persist, verify=self.verify, apply=self.apply)

    def observe(self, scope):
        self.events.append("observe")
        if self.receipt is not None:
            return copy.deepcopy(self.receipt)
        return {"now_ms": self.now,
                "reflectors": [dict(source=f"reflector-{n}", address="198.51.100.2",
                                    observed_ms=self.now) for n in range(2)],
                "resolvers": [dict(source=f"resolver-{n}", answers=["198.51.100.2"],
                                   ad=True, qname="home.example", qtype="A",
                                   observed_ms=self.now) for n in range(2)]}

    def persist(self, scope, history):
        self.events.append("persist")
        self.now += self.persist_delay
        if self.persist_ok:
            self.saved.append(history)
        return self.persist_ok

    def verify(self, scope, schema, mode):
        self.events.append("verify")
        self.now += self.verify_delay
        return (scope == self.scope and schema == 1 and self.match
                and self.installed == (mode == "update"))

    def apply(self, scope, batch, deadline):
        self.events.append("apply")
        self.batches.append((batch, deadline))
        self.now += self.apply_delay
        if not self.apply_ok or (deadline is not None and self.now >= deadline):
            return False
        self.installed = True
        self.expiry = deadline
        return True

    def start(self):
        result = self.c.initialize_closed()
        assert result["closed"] and not result["ready"]
        self.now += 1
        return result


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        # TEST-NET only. No production validation bypass exists.
        self.patch = patch.object(ipaddress.IPv4Address, "is_global",
                                  new_callable=PropertyMock, return_value=True)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.h = Harness()

    def test_initial_is_closed_and_updates_are_scoped(self):
        h = self.h
        h.start()
        self.assertNotIn("observe", h.events)
        initial = h.batches[0][0]
        self.assertTrue(initial.startswith("create table inet bynet_wan_guard\n"))
        self.assertNotIn("timeout 5000ms", initial)
        h.events.clear()
        result = h.c.refresh()
        self.assertTrue(result["ready"])
        self.assertLess(h.events.index("persist"), h.events.index("apply"))
        batch, deadline = h.batches[-1]
        self.assertEqual(deadline, h.now + 5000)
        self.assertNotIn("create", batch)
        self.assertNotIn("flush ruleset", batch)
        self.assertTrue(all("inet bynet_wan_guard " in line for line in batch.splitlines()))
        self.assertEqual(h.saved[-1].addresses, ("192.0.2.1", "198.51.100.2"))

    def test_resume_existing_is_closed_before_observation(self):
        h = self.h
        h.installed = True
        h.expiry = h.now + 5000
        result = h.c.initialize_closed(existing=True)
        self.assertTrue(result["closed"])
        self.assertIsNone(h.expiry)
        self.assertNotIn("create", h.batches[-1][0])
        self.assertNotIn("observe", h.events)

    def test_new_address_and_history_survive_mismatch_and_later_consensus(self):
        h = self.h
        h.start()
        h.receipt = h.observe(h.scope)
        h.receipt["reflectors"][0]["address"] = "203.0.113.9"
        self.assertFalse(h.c.refresh()["ready"])
        self.assertEqual(set(h.saved[-1].addresses),
                         {"192.0.2.1", "198.51.100.2", "203.0.113.9"})
        h.now += 1
        h.receipt = None
        self.assertTrue(h.c.refresh()["ready"])
        self.assertIn("203.0.113.9", h.batches[-1][0])

    def test_persistence_failure_closes_without_erasing_and_latches(self):
        h = self.h
        h.start()
        h.c.refresh()
        previous = h.saved[-1]
        h.now += 1
        h.receipt = h.observe(h.scope)
        h.receipt["reflectors"][0]["address"] = "203.0.113.9"
        h.persist_ok = False
        result = h.c.refresh()
        self.assertEqual(result["status"], "fault")
        self.assertTrue(result["closed"])
        self.assertEqual(h.saved[-1], previous)
        self.assertIn("203.0.113.9", h.c._history.addresses)
        self.assertEqual(h.batches[-1][0], "flush set inet bynet_wan_guard ready\n")
        h.persist_ok = True
        self.assertFalse(h.c.refresh()["ready"])

    def test_atomic_application_failure_preserves_durable_new_history_and_old_expiry(self):
        h = self.h
        h.start()
        h.c.refresh()
        expiry = h.expiry
        h.now += 1
        h.receipt = h.observe(h.scope)
        for r in h.receipt["reflectors"]:
            r["address"] = "203.0.113.9"
        for r in h.receipt["resolvers"]:
            r["answers"] = ["203.0.113.9"]
        h.apply_ok = False  # Both transaction and best-effort close fail atomically.
        result = h.c.refresh()
        self.assertFalse(result["closed"])
        self.assertEqual(h.expiry, expiry)
        self.assertEqual(set(h.saved[-1].addresses),
                         {"192.0.2.1", "198.51.100.2", "203.0.113.9"})
        self.assertTrue(h.c._fault)

    def test_replan_after_persistence_and_verification_delay(self):
        h = self.h
        h.start()
        h.persist_delay = 6000
        h.verify_delay = 1000
        result = h.c.refresh()
        self.assertEqual(result["lease_ms"], 3000)
        self.assertIn("timeout 3000ms", h.batches[-1][0])

    def test_expired_during_persistence_applies_closed(self):
        h = self.h
        h.start()
        h.persist_delay = 10000
        self.assertFalse(h.c.refresh()["ready"])
        self.assertIsNone(h.batches[-1][1])
        self.assertIn("198.51.100.2", h.batches[-1][0])

    def test_application_deadline_failure_never_extends(self):
        h = self.h
        h.start()
        h.apply_delay = 5000
        self.assertEqual(h.c.refresh()["status"], "fault")
        self.assertIsNone(h.expiry)

    def test_clock_rollback_before_refresh_and_during_persistence(self):
        for during in (False, True):
            with self.subTest(during=during):
                h = Harness()
                h.start()
                if during:
                    h.persist_delay = -1
                else:
                    h.now -= 2
                self.assertEqual(h.c.refresh()["status"], "fault")
                self.assertIsNone(h.expiry)
                h.now += 100
                self.assertFalse(h.c.refresh()["ready"])

    def test_stale_replay_future_invalid_and_wrong_hostname_are_closed(self):
        for change in ("stale", "replay", "future", "invalid", "hostname", "extra"):
            with self.subTest(change=change):
                h = Harness()
                h.start()
                h.receipt = h.observe(h.scope)
                self.assertTrue(h.c.refresh()["ready"])
                if change == "stale":
                    h.now += 10000
                elif change == "replay":
                    h.now += 1
                elif change == "future":
                    h.receipt["now_ms"] = h.now + 1
                else:
                    h.now += 1
                    h.receipt = None
                    h.receipt = h.observe(h.scope)
                    if change == "invalid":
                        h.receipt["resolvers"][0]["ad"] = False
                    elif change == "hostname":
                        h.receipt["resolvers"][0]["qname"] = "wrong.example"
                    else:
                        h.receipt["unexpected"] = True
                self.assertFalse(h.c.refresh()["ready"])
                self.assertIsNone(h.expiry)
                self.assertIn("198.51.100.2", h.saved[-1].addresses)

    def test_scope_or_schema_mismatch_never_mutates_table(self):
        h = self.h
        h.start()
        h.match = False
        count = len(h.batches)
        self.assertEqual(h.c.refresh()["status"], "fault")
        self.assertEqual(len(h.batches), count)
        h = Harness()
        h.c._verify = lambda scope, schema, mode: False
        self.assertEqual(h.c.initialize_closed()["status"], "fault")
        self.assertEqual(h.batches, [])

    def test_exhaustion_is_durable_sticky_and_never_evicts(self):
        addresses = tuple(f"192.0.2.{n}" for n in range(1, 65))
        h = Harness(addresses)
        h.start()
        self.assertFalse(h.c.refresh()["ready"])
        self.assertTrue(h.saved[-1].exhausted)
        self.assertEqual(h.saved[-1].addresses, addresses)
        h.now += 1
        h.receipt = h.observe(h.scope)
        for r in h.receipt["reflectors"]:
            r["address"] = "192.0.2.1"
        for r in h.receipt["resolvers"]:
            r["answers"] = ["192.0.2.1"]
        self.assertFalse(h.c.refresh()["ready"])
        self.assertTrue(h.saved[-1].exhausted)
        self.assertEqual(h.saved[-1].addresses, addresses)

    def test_no_address_output_or_exception_details(self):
        h = self.h
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            h.start()
            result = h.c.refresh()
            def failing(scope):
                raise RuntimeError("198.51.100.2 sensitive fixture")
            h.c._observe = failing
            failure = h.c.refresh()
        self.assertEqual(output.getvalue(), "")
        public = json.dumps([result, failure]) + repr(h.scope) + repr(h.history) + repr(h.c)
        self.assertNotIn("192.0.2", public)
        self.assertNotIn("198.51.100", public)
        self.assertNotIn("sensitive", public)

    def test_immutable_scope_and_history_and_invalid_trusted_state(self):
        with self.assertRaises(FrozenInstanceError):
            self.h.scope.uid = 1
        with self.assertRaises(FrozenInstanceError):
            self.h.history.exhausted = True
        with self.assertRaisesRegex(ValueError, "^invalid trusted state$"):
            Harness(["invalid sensitive value"])


if __name__ == "__main__":
    unittest.main()
