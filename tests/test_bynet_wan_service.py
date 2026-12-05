"""Synthetic offline fixtures only; no network, nft, systemctl or host state."""

import copy
import io
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import PropertyMock, patch

from scripts import bynet_wan_service as service
from scripts import bynet_wan_guard as guard
from tests.test_bynet_wan_coordinator import Harness

BOOT = "00000000-0000-0000-0000-000000000001"
OTHER_BOOT = "00000000-0000-0000-0000-000000000002"
POLICY = dict(ucg_isolation_separately_verified_primary=True, lease_ms=180000, refresh_ms=60000)


def cfg():
    return dict(uid=23456, interface="wan-test0", hostname="home.example",
                initial_home="192.0.2.1", source_bind="10.0.0.2", policy=copy.deepcopy(POLICY))


def proof():
    h = Harness()
    result = h.observe(h.scope)
    for key, sources in (("reflectors", service.observer.REFLECTORS),
                         ("resolvers", service.observer.RESOLVERS)):
        for record, source in zip(result[key], sources):
            record["source"] = source[0]
    return result


def snapshot(config, history):
    objects = service.expected_structure(config)
    objects[1]["set"]["elem"] = history
    return {"nftables": objects}


class ServiceTests(unittest.TestCase):
    def setUp(self):
        p = patch.object(ipaddress.IPv4Address, "is_global", new_callable=PropertyMock, return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.cfg = cfg()
        self.state = service.initialize_state(self.cfg, BOOT, 9000)
        self.receipt = service.receipt(self.cfg, BOOT, proof())

    def consume(self, state=None, envelope=None, now=11000):
        return service.consume(state or self.state, envelope or self.receipt,
                               cfg=self.cfg, boot=BOOT, now=now)

    def test_explicit_policy_oldest_deadline_default_unchanged(self):
        state, plan = self.consume()
        self.assertEqual(plan["lease_ms"], 179000)
        self.assertEqual(plan["valid_until_ms"], 190000)
        self.assertEqual(state["history"], ["192.0.2.1", "198.51.100.2"])
        request = service.request(self.cfg, self.state["history"], False, 11000, proof())
        self.assertEqual(guard.plan(request)["lease_ms"], 5000)
        self.assertEqual(guard.plan(request, deployment_policy=POLICY)["lease_ms"], 179000)
        for change in ({"lease_ms": 180001}, {"refresh_ms": 60001},
                       {"ucg_isolation_separately_verified_primary": False}, {"extra": 1}):
            with self.assertRaises(ValueError):
                guard.plan(request, deployment_policy={**POLICY, **change})

    def test_freshness_and_deadline_margin(self):
        self.assertFalse(self.consume(now=20000)[1]["ready"])
        state, _ = self.consume()
        plan = service.issuance_plan(self.cfg, state, proof(), 12000)
        self.assertEqual(plan["lease_ms"], 176500)
        self.assertLessEqual(12000 + service.EXECUTION_LIMIT_MS + plan["lease_ms"], 190000)
        self.assertFalse(service.issuance_plan(self.cfg, state, proof(), 18500)["ready"])

    def test_consensus_failure_keeps_discoveries_and_consumes(self):
        self.receipt["proof"]["reflectors"][0]["address"] = "203.0.113.9"
        state, plan = self.consume()
        self.assertFalse(plan["ready"])
        self.assertIn("203.0.113.9", state["history"])
        with self.assertRaises(ValueError):
            self.consume(state=state, now=12000)

    def test_boot_scope_replay_future_and_sample_reuse_rejected(self):
        for change in ("boot", "scope", "future", "old_sample", "source", "extra"):
            envelope = copy.deepcopy(self.receipt)
            if change == "boot":
                envelope["boot"] = OTHER_BOOT
            elif change == "scope":
                envelope["config"]["uid"] += 1
            elif change == "future":
                envelope["proof"]["now_ms"] = 12000
            elif change == "old_sample":
                envelope["proof"]["reflectors"][0]["observed_ms"] = 9000
            elif change == "source":
                envelope["proof"]["reflectors"][0]["source"] = "arbitrary"
            else:
                envelope["extra"] = True
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.consume(envelope=envelope)
        state, _ = self.consume()
        restarted = service.decode(service.encode(state))
        with self.assertRaises(ValueError):
            self.consume(state=restarted)
        rebooted = service.initialize_state(self.cfg, OTHER_BOOT, 1, restarted)
        self.assertEqual(rebooted["history"], restarted["history"])
        with self.assertRaises(ValueError):
            service.consume(rebooted, self.receipt, cfg=self.cfg, boot=OTHER_BOOT, now=11000)

    def test_startup_observation_before_initializer_is_rejected(self):
        # The observer started before initialization, even though its final
        # receipt was written later. The oldest sample must remain rejected.
        first = proof()
        first["now_ms"] = 10500
        first["reflectors"][0]["observed_ms"] = 10000
        for record in first["reflectors"][1:] + first["resolvers"]:
            record["observed_ms"] = 10500
        initialized = service.initialize_state(self.cfg, BOOT, 10200)
        with self.assertRaises(ValueError):
            service.consume(initialized, service.receipt(self.cfg, BOOT, first),
                            cfg=self.cfg, boot=BOOT, now=11000)
        # A completely new observation after initialization succeeds.
        for record in first["reflectors"] + first["resolvers"]:
            record["observed_ms"] = 11200
        first["now_ms"] = 11200
        updated, plan = service.consume(initialized, service.receipt(self.cfg, BOOT, first),
                                        cfg=self.cfg, boot=BOOT, now=11300)
        self.assertTrue(plan["ready"])
        self.assertIn(self.cfg["initial_home"], updated["history"])

    def test_wan_change_dns_lag_then_consensus_and_reboot(self):
        state, initial = self.consume()
        self.assertTrue(initial["ready"])
        previous = set(state["history"])
        changed = proof()
        changed["now_ms"] = 70000
        for row in changed["reflectors"]:
            row.update(address="203.0.113.9", observed_ms=70000)
        for row in changed["resolvers"]:
            row["observed_ms"] = 70000
        # WAN has changed but both authenticated DNS resolvers still see old IP.
        state, pending = self.consume(state=state, envelope=service.receipt(self.cfg, BOOT, changed), now=70100)
        self.assertFalse(pending["ready"])
        self.assertEqual(pending["lease_ms"], 0)
        self.assertEqual(set(state["history"]), previous | {"203.0.113.9"})
        # A second sample after DNS propagation establishes independent agreement.
        changed["now_ms"] = 130000
        for row in changed["reflectors"] + changed["resolvers"]:
            row["observed_ms"] = 130000
        for row in changed["resolvers"]:
            row["answers"] = ["203.0.113.9"]
        state, restored = self.consume(state=state, envelope=service.receipt(self.cfg, BOOT, changed), now=130100)
        self.assertTrue(restored["ready"])
        self.assertEqual(set(state["history"]), previous | {"203.0.113.9"})
        self.assertLessEqual(restored["lease_ms"], 180000)
        rebooted = service.initialize_state(self.cfg, OTHER_BOOT, 100, state)
        self.assertEqual(rebooted["history"], state["history"])
        with self.assertRaises(ValueError):
            service.consume(rebooted, service.receipt(self.cfg, BOOT, changed),
                            cfg=self.cfg, boot=OTHER_BOOT, now=200)

    def test_exhaustion_sticky_across_reboot(self):
        self.state["history"] = [f"192.0.2.{i}" for i in range(1, 65)]
        state, plan = self.consume()
        self.assertTrue(state["exhausted"])
        self.assertFalse(plan["ready"])
        self.assertEqual(state["history"], self.state["history"])
        reboot = service.initialize_state(self.cfg, OTHER_BOOT, 1, state)
        self.assertTrue(reboot["exhausted"])

    def test_exact_snapshot_and_safe_metadata(self):
        value = snapshot(self.cfg, self.state["history"])
        self.assertTrue(service.verify_snapshot(service.encode(value), self.cfg, self.state["history"], closed=True))
        for entry in value["nftables"]:
            next(iter(entry.values()))["handle"] = 12
        value["nftables"].insert(0, {"metainfo": dict(version="synthetic", release_name="test", json_schema_version=1)})
        self.assertTrue(service.verify_snapshot(service.encode(value), self.cfg, self.state["history"], closed=True))

    def test_structural_mutations_rejected(self):
        mutations = [
            lambda a: a[0]["table"].update(name="other"),
            lambda a: a[1]["set"].update(size=65),
            lambda a: a[1]["set"].update(flags=["interval"]),
            lambda a: a[1]["set"].update(elem=[]),
            lambda a: a[2]["set"].update(timeout=180000),
            lambda a: a[3]["chain"].update(prio=11),
            lambda a: a[3]["chain"].update(hook="input"),
            lambda a: a[3]["chain"].update(policy="drop"),
            lambda a: a[5]["rule"]["expr"][1]["match"].update(right=23457),
            lambda a: a[5]["rule"]["expr"][2]["match"].update(right="other0"),
            lambda a: a[6]["rule"]["expr"].append({"accept": None}),
            lambda a: a.append(copy.deepcopy(a[8])),
            lambda a: a[3]["chain"].update(prio=10.0),
            lambda a: a[8]["rule"].update(comment="unknown"),
        ]
        for mutate in mutations:
            value = snapshot(self.cfg, self.state["history"])
            mutate(value["nftables"])
            self.assertFalse(service.verify_snapshot(service.encode(value), self.cfg, self.state["history"]))
        value = snapshot(self.cfg, self.state["history"])
        value["nftables"][6:9] = reversed(value["nftables"][6:9])
        self.assertFalse(service.verify_snapshot(service.encode(value), self.cfg, self.state["history"]))

    def test_dynamic_ready_never_ignored(self):
        value = snapshot(self.cfg, self.state["history"])
        element = dict(val="wan-test0", timeout=179, expires=178)
        value["nftables"][2]["set"]["elem"] = [{"elem": element}]
        verify = lambda **kw: service.verify_snapshot(service.encode(value), self.cfg, self.state["history"], **kw)
        self.assertFalse(verify())
        self.assertTrue(verify(remaining_ms=178000))
        self.assertFalse(verify(closed=True, remaining_ms=178000))
        self.assertFalse(verify(remaining_ms=177999))
        element["val"] = "other0"
        self.assertFalse(verify(remaining_ms=178000))

    def test_config_decode_and_disabled_cli(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'x' * (service.MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                service.decode(raw)
        for key, value in (("uid", True), ("url", "https://invalid.example"), ("source_bind", "0.0.0.0")):
            with self.assertRaises(ValueError):
                service.config({**self.cfg, key: value})
        for mode in ("observe", "initialize", "refresh", "close"):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(service.main([mode]), 2)
            self.assertIn("not_implemented", output.getvalue())
            self.assertNotIn("192.0.2", output.getvalue())

    def test_private_store_durability_restart_symlinks_permissions(self):
        # Synthetic temp files only. Emulate root ownership, retaining all other
        # stat fields and real mode/link checks; never chown or inspect host files.
        real_stat, real_fstat = os.stat, os.fstat
        def root_info(info):
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            with patch.object(service.os, "stat", side_effect=lambda *a, **k: root_info(real_stat(*a, **k))), \
                 patch.object(service.os, "fstat", side_effect=lambda *a, **k: root_info(real_fstat(*a, **k))):
                with service.PrivateStore(directory) as store:
                    store.write_state(self.state)
                    store.consume_receipt(self.receipt, cfg=self.cfg, boot=BOOT, now=11000)
                with service.PrivateStore(directory) as store:
                    with self.assertRaises(ValueError):
                        store.consume_receipt(self.receipt, cfg=self.cfg, boot=BOOT, now=12000)
                    previous = store.read("state.json")
                    with patch.object(service.os, "replace", side_effect=OSError("synthetic failure")):
                        with self.assertRaises(OSError):
                            store.write_state(self.state)
                    self.assertEqual(store.read("state.json"), previous)
                state_path = Path(directory) / "state.json"
                state_path.chmod(0o644)
                with service.PrivateStore(directory) as store, self.assertRaises(ValueError):
                    store.read("state.json")
                state_path.unlink()
                state_path.symlink_to("missing-synthetic-target")
                with service.PrivateStore(directory) as store:
                    with self.assertRaises(OSError):
                        store.read("state.json")
                    with self.assertRaises(ValueError):
                        store.write_state(self.state)
                os.chmod(directory, 0o755)
                with self.assertRaises(ValueError):
                    with service.PrivateStore(directory):
                        pass

    def test_coordinator_policy_is_opt_in_and_copied(self):
        h = Harness()
        policy = copy.deepcopy(POLICY)
        h.c = service_guard_coordinator(h, policy)
        policy["lease_ms"] = 999999
        h.start()
        self.assertEqual(h.c.refresh()["lease_ms"], 180000)


def service_guard_coordinator(h, policy):
    from scripts.bynet_wan_coordinator import Coordinator
    return Coordinator(h.scope, h.history, observe=h.observe, clock=lambda: h.now,
                       persist=h.persist, verify=h.verify, apply=h.apply,
                       deployment_policy=policy)


if __name__ == "__main__":
    unittest.main()
