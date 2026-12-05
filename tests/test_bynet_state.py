"""Synthetic policy/accounting tests. No operational files or network access."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from backend.bynet import private
from backend.bynet.errors import Error
from backend.bynet.state import Store, digest, stamp, validate_create


REQUEST = {"owner_label": "Synthetic household", "label": "Synthetic phone",
           "platform": "android", "core_version": "1.12.0", "quota_bytes": 1000,
           "validity_seconds": 60, "expires_at": None}


class StateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-state-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.clock = [1800000000.0]
        self.store = Store.initialize(self.root, clock=lambda: self.clock[0], monotonic=lambda: self.clock[0])
        self.addCleanup(lambda: self.store.close())

    def create(self, **changes):
        device, token = self.store.create(dict(REQUEST, **changes))
        return device["id"], token

    def assert_split(self, identity, up, down):
        status = self.store.status(identity)
        self.assertEqual((status["upload_bytes"], status["download_bytes"]), (up, down))
        if up is not None:
            self.assertGreaterEqual(min(up, down), 0)
            self.assertEqual(up + down, status["used_bytes"])
        return status

    def measured_epoch(self, identity, up, down):
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, up, down)
        self.store.account(identity, epoch, up, down)
        self.store.close_epoch(identity, epoch)
        return epoch

    def test_validity_time_uses_server_clock_and_effective_deadline(self):
        identity, _ = self.create(validity_seconds=60, expires_at=stamp(self.clock[0]+40))
        before = self.store.status(identity)
        self.assertEqual((before["validity_state"], before["validity_elapsed_seconds"],
                          before["validity_remaining_seconds"]), ("awaiting_first_use", 0, 40))
        self.clock[0] += 5
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 0, 0)
        self.assertEqual(self.store.status(identity)["validity_remaining_seconds"], 35)
        self.clock[0] += 5
        self.store.account(identity, epoch, 20, 10)
        self.clock[0] += 10
        active = self.store.status(identity)
        self.assertEqual(active["observed_at"], stamp(self.clock[0]))
        self.assertEqual((active["validity_state"], active["validity_elapsed_seconds"],
                          active["validity_remaining_seconds"]), ("running", 15, 20))
        self.clock[0] += 30
        expired = self.store.status(identity)
        self.assertEqual((expired["validity_state"], expired["validity_elapsed_seconds"],
                          expired["validity_remaining_seconds"]), ("expired", 35, 0))
        self.assertEqual(expired["status"], "expired")

    def test_unlimited_absolute_only_and_unknown_validity(self):
        identity, _ = self.create(validity_seconds=None)
        result = self.store.status(identity)
        self.assertEqual((result["validity_state"], result["validity_elapsed_seconds"],
                          result["validity_remaining_seconds"]), ("unlimited", None, None))
        self.store.mutate(identity, "renew", {"expires_at": stamp(self.clock[0]+120)})
        result = self.store.status(identity)
        self.assertEqual((result["validity_state"], result["validity_elapsed_seconds"],
                          result["validity_remaining_seconds"]), ("running", None, 120))
        self.store.db.execute("UPDATE devices SET time_fault=1 WHERE id=?", (identity,))
        result = self.store.status(identity)
        self.assertEqual((result["validity_state"], result["validity_elapsed_seconds"],
                          result["validity_remaining_seconds"]), ("unknown", None, None))

    def test_first_use_duration_and_activity_are_separate_from_phone_connection(self):
        identity, _ = self.create()
        self.assertEqual(self.store.status(identity)["validity_remaining_seconds"], 60)
        epoch, _ = self.store.begin_epoch(identity)
        self.store.acknowledge(identity, self.clock[0]+7)
        idle = self.store.status(identity)
        self.assertEqual(idle["activity_state"], "no_recent_traffic")
        self.assertEqual(idle["tunnel_state"], "unknown")
        self.store.account(identity, epoch, 7, 11)
        recent = self.store.status(identity)
        self.assertTrue(recent["online"])
        self.assertEqual(recent["activity_state"], "recent_traffic")
        self.assertEqual(recent["tunnel_state"], "unknown")
        self.clock[0] += 11
        self.store.acknowledge(identity, self.clock[0]+7)
        self.assertEqual(self.store.status(identity)["activity_state"], "no_recent_traffic")
        self.store.db.execute("UPDATE devices SET accounting_uncertain=1 WHERE id=?", (identity,))
        self.assertEqual(self.store.status(identity)["activity_state"], "unknown")
        self.store.mutate(identity, "disable", {})
        result = self.store.status(identity)
        self.assertEqual(result["activity_state"], "restricted")
        self.assertEqual(result["tunnel_state"], "unknown")
        self.assertEqual(result["validity_elapsed_seconds"], 11)

    def test_preflight_crash_windows_and_legacy(self):
        for mode in ("preflight", "exposed", "legacy", "malformed", "mismatch", "sampled"):
            with self.subTest(mode=mode):
                identity, _ = self.create()
                epoch, _ = self.store.begin_epoch(identity, preflight=mode != "legacy")
                if mode == "exposed":
                    self.store.expose_epoch(identity, epoch)
                elif mode == "malformed":
                    self.store.db.execute("UPDATE meta SET value='{}' WHERE key=?", ("preflight:" + epoch,))
                elif mode == "mismatch":
                    self.store.db.execute("UPDATE devices SET used_bytes=1 WHERE id=?", (identity,))
                elif mode == "sampled":
                    self.store.account(identity, epoch, 0, 0)
                # Reopen proves recovery uses durable evidence, not process memory.
                self.store.close()
                self.store = Store(self.root, clock=lambda: self.clock[0], monotonic=lambda: self.clock[0])
                self.store.recover()
                row = self.store.get(identity)
                clean = mode == "preflight"
                self.assertEqual(bool(row["fault"]), not clean)
                self.assertEqual(bool(row["time_fault"]), not clean)
                self.assertEqual(row["reserved_bytes"], 0 if clean else 1000 - row["used_bytes"])
                self.assertIsNone(row["activated_at"])
                self.assertFalse(self.store.db.execute("SELECT 1 FROM meta WHERE key GLOB 'preflight:*'").fetchone())
                self.store.recover()
                self.assertEqual(row, self.store.get(identity))

    def test_preflight_marker_is_atomic_and_foreign_evidence_is_rejected(self):
        identity, _ = self.create()
        with self.assertRaises(RuntimeError):
            with self.store.transaction():
                self.store.begin_epoch(identity, preflight=True)
                raise RuntimeError("synthetic rollback")
        self.assertIsNone(self.store.get(identity)["current_epoch"])
        self.assertFalse(self.store.db.execute("SELECT 1 FROM meta WHERE key GLOB 'preflight:*'").fetchone())
        epoch, _ = self.store.begin_epoch(identity, preflight=True)
        other, _ = self.create()
        foreign, _ = self.store.begin_epoch(other, preflight=True)
        self.store.db.execute("UPDATE meta SET value=(SELECT value FROM meta WHERE key=?) WHERE key=?",
                              ("preflight:" + foreign, "preflight:" + epoch))
        self.store.recover()
        self.assertTrue(self.store.get(identity)["fault"])
        self.assertFalse(self.store.get(other)["fault"])

    def test_preflight_exposure_requires_standalone_commit_and_close_cleans(self):
        identity, _ = self.create()
        epoch, _ = self.store.begin_epoch(identity, preflight=True)
        with self.store.transaction():
            with self.assertRaises(Error):
                self.store.expose_epoch(identity, epoch)
            self.assertTrue(self.store._is_preflight(self.store.get(identity), epoch))
        self.store.close_epoch(identity, epoch)
        self.assertFalse(self.store.db.execute("SELECT 1 FROM meta WHERE key GLOB 'preflight:*'").fetchone())
        self.store.db.execute("INSERT INTO meta VALUES ('preflight:orphan','garbage')")
        self.store.recover()
        self.assertFalse(self.store.db.execute("SELECT 1 FROM meta WHERE key GLOB 'preflight:*'").fetchone())

    def test_exposed_recovery_eligibility_preserves_measurements_and_deadlines(self):
        for quota, duration, measured, fault, time_fault, action in (
                (None, None, False, 0, 0, None), (None, 60, True, 0, 0, None),
                (None, 60, False, 0, 0, None), (1000, 60, True, 0, 0, None),
                (None, None, True, 1, 0, None), (None, None, True, 0, 1, None),
                (None, 60, True, 0, 0, "revoke"), (None, 60, True, 0, 0, "disable"),
                (None, 60, True, 0, 0, "expire")):
            with self.subTest(quota=quota, duration=duration, measured=measured, fault=fault, time_fault=time_fault, action=action):
                identity, _ = self.create(quota_bytes=quota, validity_seconds=duration)
                epoch, _ = self.store.begin_epoch(identity)
                if measured:
                    self.store.account(identity, epoch, 20, 30)
                self.store.db.execute("UPDATE devices SET fault=?,time_fault=? WHERE id=?", (fault, time_fault, identity))
                if action == "expire":
                    self.store.mutate(identity, "renew", {"expires_at": "2020-01-01T00:00:00Z"})
                elif action:
                    self.store.mutate(identity, action, {})
                before = self.store.get(identity)
                self.store.recover()
                after = self.store.get(identity)
                for key in ("used_bytes", "activated_at", "absolute_expiry", "validity_seconds"):
                    self.assertEqual(after[key], before[key])
                self.assertTrue(after["accounting_uncertain"])
                eligible = quota is None and not fault and not time_fault and (duration is None or measured) and not action
                if eligible:
                    new, _ = self.store.begin_epoch(identity)
                    self.store.close_epoch(identity, new)
                else:
                    with self.assertRaises(Error):
                        self.store.begin_epoch(identity)

    def test_directional_multiple_epochs_duplicate_samples_and_profiles(self):
        first, _ = self.create()
        second, _ = self.create(quota_bytes=None)
        self.assert_split(first, 0, 0)
        self.measured_epoch(first, 20, 30)
        self.measured_epoch(first, 7, 11)
        self.measured_epoch(second, 200, 300)
        self.assert_split(first, 27, 41)
        other = self.assert_split(second, 200, 300)
        self.assertIsNone(other["remaining_bytes"])
        self.assertEqual({d["id"]: d["upload_bytes"] for d in self.store.listing()},
                         {first: 27, second: 200})

    def test_directional_future_resets_reopen_and_audit_order_not_time(self):
        identity, _ = self.create()
        self.measured_epoch(identity, 20, 30)
        activation = self.store.status(identity)["activated_at"]
        for up, down in [(7, 11), (13, 17)]:
            self.store.mutate(identity, "renew", {"reset_usage": True})
            self.assert_split(identity, 0, 0)
            # All epochs and resets have the same timestamp; deliberately put
            # an older audit in the future as well. Only the ID establishes order.
            self.store.db.execute("UPDATE policy_audit SET at=at+1000 WHERE id=(SELECT MIN(id) FROM policy_audit)")
            self.measured_epoch(identity, up, down)
            self.assert_split(identity, up, down)
            self.store.close()
            self.store = Store(self.root, clock=lambda: self.clock[0], monotonic=lambda: self.clock[0])
            self.assert_split(identity, up, down)
        self.assertEqual(self.store.status(identity)["activated_at"], activation)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM epochs").fetchone()[0], 3)
        self.assertEqual(self.store.db.execute("PRAGMA user_version").fetchone()[0], 1)

    def test_directional_legacy_reset_and_stale_mixed_version_baseline(self):
        identity, _ = self.create()
        self.measured_epoch(identity, 20, 30)
        self.store.mutate(identity, "renew", {"reset_usage": True})
        key = "directional_baseline:" + identity
        baseline = self.store.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()[0]
        self.measured_epoch(identity, 7, 11)
        self.store.mutate(identity, "renew", {"reset_usage": True})
        # An older writer would leave a previous baseline untouched.
        self.store.db.execute("UPDATE meta SET value=? WHERE key=?", (baseline, key))
        self.assert_split(identity, 0, 0)
        self.measured_epoch(identity, 13, 17)
        self.assert_split(identity, None, None)
        self.store.db.execute("DELETE FROM meta WHERE key=?", (key,))
        self.assert_split(identity, None, None)
        # A future explicit reset recovers a known split even after legacy resets.
        self.store.mutate(identity, "renew", {"reset_usage": True})
        self.measured_epoch(identity, 2, 3)
        self.assert_split(identity, 2, 3)

    def test_directional_legacy_zero_reset_can_reconcile_whole_history(self):
        identity, _ = self.create()
        self.store.mutate(identity, "renew", {"reset_usage": True})
        self.store.db.execute("DELETE FROM meta WHERE key=?", ("directional_baseline:" + identity,))
        self.measured_epoch(identity, 7, 11)
        self.assert_split(identity, 7, 11)
        # Nonzero totals without corresponding epoch evidence are never split.
        self.store.db.execute("UPDATE devices SET used_bytes=99 WHERE id=?", (identity,))
        self.assert_split(identity, None, None)

    def test_directional_uncertainty_is_separate_from_held_credit(self):
        for quota in (1000, None):
            identity, _ = self.create(quota_bytes=quota)
            epoch, _ = self.store.begin_epoch(identity)
            self.store.account(identity, epoch, 5, 10)
            self.store.close_epoch(identity, epoch, uncertain=True)
            status = self.assert_split(identity, 5, 10)
            self.assertTrue(status["accounting_uncertain"])
            self.assertEqual(status["reserved_bytes"], 985 if quota else 0)
            self.store.mutate(identity, "renew", {"quota_bytes": 1001})
            status = self.assert_split(identity, 5, 10)
            self.assertTrue(status["accounting_uncertain"])
            self.assertEqual(status["remaining_bytes"], 1 if quota else 986)

    def test_directional_reset_baseline_rolls_back_with_audit_and_device(self):
        import sqlite3
        identity, _ = self.create()
        self.measured_epoch(identity, 20, 30)
        self.store.mutate(identity, "renew", {"reset_usage": True})
        self.measured_epoch(identity, 7, 11)
        before = self.store.db.execute("SELECT value FROM meta WHERE key=?", ("directional_baseline:" + identity,)).fetchone()[0]
        self.store.db.execute("CREATE TEMP TRIGGER fail_reset BEFORE UPDATE OF used_bytes ON devices "
                              "WHEN NEW.used_bytes=0 BEGIN SELECT RAISE(ABORT, 'synthetic'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.mutate(identity, "renew", {"reset_usage": True})
        self.assert_split(identity, 7, 11)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM policy_audit").fetchone()[0], 1)
        self.assertEqual(self.store.db.execute("SELECT value FROM meta WHERE key=?", ("directional_baseline:" + identity,)).fetchone()[0], before)

    def test_directional_bounded_history_malformed_baselines_and_no_sql_overflow(self):
        identity, _ = self.create(quota_bytes=None)
        self.measured_epoch(identity, 20, 30)
        self.store.mutate(identity, "renew", {"reset_usage": True})
        self.measured_epoch(identity, 7, 11)
        key = "directional_baseline:" + identity
        audit = self.store.db.execute("SELECT MAX(id) FROM policy_audit").fetchone()[0]
        for value in ('invalid', '[true,20,30]', '[1,-1,30]', '[1,20]', '[' * 129,
                      json.dumps([audit, 2**64, 30]),
                      json.dumps([audit, 100, 30])):
            self.store.db.execute("UPDATE meta SET value=? WHERE key=?", (value, key))
            self.assert_split(identity, None, None)
        for n in range(8):
            self.store.db.execute("INSERT INTO epochs(id,device_id,up,down,started_at,sampled_at,closed) VALUES (?,?,?,?,0,0,1)",
                                  ("synthetic-" + str(n), identity, 2**60, 0))
        self.assert_split(identity, None, None)
        self.store.mutate(identity, "renew", {"reset_usage": True})
        self.assert_split(identity, 0, 0)
        self.assertIsNone(self.store.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone())
        self.measured_epoch(identity, 1, 2)
        self.assert_split(identity, None, None)

    def test_hashes_scoped_tokens_and_unique_transport(self):
        first, a = self.create()
        second, b = self.create()
        self.assertTrue(a != b, "Device tokens must be independent")
        rows = [self.store.get(x) for x in (first, second)]
        self.assertTrue(rows[0]["transport_id"] != rows[1]["transport_id"], "Transport credentials must be independent")
        self.assertEqual(self.store.authenticate(a), first)
        self.assertEqual(rows[0]["token_hash"], digest(a))
        for secret in (a, b, private.read(self.root / "admin.token").strip()):
            self.assertFalse(secret.encode() in (self.root / "state.sqlite3").read_bytes(), "Plaintext API token found in database")
        public = json.dumps(self.store.listing())
        for row in rows:
            self.assertFalse(row["transport_id"] in public, "Transport credential exposed in status")
            self.assertNotIn(row["token_hash"], public)
        self.assertEqual((self.root / "state.sqlite3").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "admin.token").stat().st_mode & 0o777, 0o600)

    def test_subscription_recovery_restart_and_legacy_rotation(self):
        identity, original = self.create(quota_bytes=1_000_000_000, validity_seconds=86400)
        transport = self.store.get(identity)["transport_id"]
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 123, 456)
        before = self.store.get(identity)
        reopened = Store(self.root, clock=lambda:self.clock[0], monotonic=lambda:self.clock[0])
        try:
            status, recovered = reopened.recover_subscription(identity)
            self.assertEqual(recovered, original)
            self.assertEqual(status["used_bytes"], 579)
            self.assertEqual(status["quota_bytes"], 1_000_000_000)
            self.assertEqual(reopened.get(identity), before)
            # Simulate a pre-recovery legacy database row. Its old link is
            # still valid and the missing nonce cannot be reconstructed.
            with reopened.transaction():
                reopened.db.execute("DELETE FROM meta WHERE key=?", (reopened._subscription_nonce_key(identity),))
            with self.assertRaises(Error) as legacy:
                reopened.recover_subscription(identity)
            self.assertEqual(legacy.exception.code, "subscription_legacy")
            self.assertEqual(reopened.authenticate(original), identity)
            _, replacement = reopened.mutate(identity,"rotate-token",{})
            self.assertNotEqual(replacement, original)
            self.assertEqual(reopened.recover_subscription(identity)[1], replacement)
            self.assertEqual(reopened.get(identity)["transport_id"], transport)
            for name in ("used_bytes","reserved_bytes","activated_at","quota_bytes","validity_seconds",
                         "absolute_expiry","revision","current_epoch","slot"):
                self.assertEqual(reopened.get(identity)[name], before[name], name)
            with self.assertRaises(Error):
                reopened.authenticate(original)
            self.assertEqual(reopened.authenticate(replacement), identity)
            self.assertNotIn(replacement.encode(), (self.root/"state.sqlite3").read_bytes())
            reopened.mutate(identity,"revoke",{})
            with self.assertRaises(Error):
                reopened.recover_subscription(identity)
            with self.assertRaises(Error):
                reopened.mutate(identity,"rotate-token",{})
            self.assertIsNone(reopened.db.execute("SELECT value FROM meta WHERE key=?",
                                (reopened._subscription_nonce_key(identity),)).fetchone())
        finally:
            reopened.close()

    def test_subscription_recovery_corrupt_nonce_or_missing_root_fails_closed(self):
        identity, token = self.create()
        row = self.store.get(identity)
        key = self.store._subscription_nonce_key(identity)
        nonce = self.store.db.execute("SELECT value FROM meta WHERE key=?",(key,)).fetchone()[0]
        self.store.db.execute("UPDATE meta SET value=? WHERE key=?",("0"*64,key))
        with self.assertRaises(Error) as unavailable:
            self.store.recover_subscription(identity)
        self.assertEqual(unavailable.exception.status,503)
        self.assertEqual(self.store.authenticate(token),identity)
        self.store.db.execute("UPDATE meta SET value=? WHERE key=?",(nonce,key))
        with mock.patch.object(private,"read",side_effect=Error("private_state","Synthetic failure.")):
            with self.assertRaises(Error):
                self.store.recover_subscription(identity)
            with self.assertRaises(Error):
                self.store.mutate(identity,"rotate-token",{})
            with self.assertRaises(Error):
                self.create()
        self.assertEqual(self.store.get(identity),row)
        self.assertEqual(self.store.recover_subscription(identity)[1],token)
        self.assertEqual(len(self.store.listing()),1)

    def test_rotation_invalidates_token_but_not_transport(self):
        identity, old = self.create()
        transport = self.store.get(identity)["transport_id"]
        _, new = self.store.mutate(identity, "rotate-token", {})
        with self.assertRaises(Error):
            self.store.authenticate(old)
        self.assertEqual(self.store.authenticate(new), identity)
        self.assertTrue(self.store.get(identity)["transport_id"] == transport, "API rotation changed transport identity")
        with self.assertRaises(Error):
            self.store.authenticate(new, admin=True)

    def test_zero_counter_and_download_status_never_activate(self):
        identity, _ = self.create()
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 0, 0)
        self.assertIsNone(self.store.status(identity)["activated_at"])
        self.assertIsNone(self.store.status(identity)["expires_at"])
        self.assertFalse(self.store.status(identity)["online"])

    def test_first_use_expiry_is_persistent_and_not_renewed_implicitly(self):
        identity, _ = self.create()
        epoch, _ = self.store.begin_epoch(identity)
        self.clock[0] += 5
        self.store.account(identity, epoch, 10, 20)
        original = self.store.status(identity)
        self.assertEqual(original["activated_at"], stamp(1800000000))
        self.clock[0] += 10
        self.store.account(identity, epoch, 20, 40)
        self.store.close_epoch(identity, epoch)
        self.store.close()
        self.store = Store(self.root, clock=lambda: self.clock[0], monotonic=lambda: self.clock[0])
        self.assertEqual(self.store.status(identity)["expires_at"], original["expires_at"])
        self.assertEqual(self.store.status(identity)["used_bytes"], 60)
        self.store.mutate(identity, "renew", {"quota_bytes": 2000, "reset_usage": True})
        self.assertEqual(self.store.status(identity)["activated_at"], original["activated_at"])
        self.assertEqual(self.store.status(identity)["used_bytes"], 0)
        self.clock[0] = 1800000060
        self.assertEqual(self.store.status(identity)["status"], "expired")
        self.clock[0] -= 50
        self.assertEqual(self.store.status(identity)["status"], "expired")

    def test_new_epochs_do_not_reset_cumulative_quota(self):
        identity, _ = self.create(quota_bytes=100)
        first, _ = self.store.begin_epoch(identity)
        self.store.account(identity, first, 20, 30)
        self.store.account(identity, first, 20, 30)
        self.store.close_epoch(identity, first)
        second, _ = self.store.begin_epoch(identity)
        self.store.account(identity, second, 25, 30)
        status = self.store.status(identity)
        self.assertEqual(status["used_bytes"], 105)
        self.assertEqual(status["remaining_bytes"], 0)
        self.assertEqual(status["status"], "exhausted")

    def test_directional_rollback_and_unknown_epoch_fail_closed(self):
        for unknown in (False, True):
            identity, _ = self.create()
            epoch, _ = self.store.begin_epoch(identity)
            self.store.account(identity, epoch, 100, 100)
            with self.assertRaises(Error):
                self.store.account(identity, "unknown" if unknown else epoch, 90, 150)
            self.assertEqual(self.store.status(identity)["used_bytes"], 200)
            self.assertTrue(self.store.get(identity)["fault"])
            self.assertEqual(self.store.status(identity)["enforcement"], "unavailable")
            self.store.close_epoch(identity, epoch)
            with self.assertRaises(Error):
                self.store.begin_epoch(identity)

    def test_crash_recovery_retains_usage_and_requires_explicit_new_allowance(self):
        identity, _ = self.create()
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 12, 34)
        self.store.recover()
        self.assertEqual(self.store.status(identity)["used_bytes"], 46)
        with self.assertRaises(Error):
            self.store.begin_epoch(identity)
        self.store.mutate(identity, "renew", {"quota_bytes": 2000})
        next_epoch, _ = self.store.begin_epoch(identity)
        self.assertEqual(self.store.status(identity)["used_bytes"], 46)
        self.assertTrue(self.store.status(identity)["accounting_uncertain"])
        self.store.close_epoch(identity, next_epoch)
        audit = self.store.db.execute("SELECT action,measured_before FROM policy_audit WHERE device_id=?", (identity,)).fetchone()
        self.assertEqual(tuple(audit), ("new_allowance", 46))
        self.store.mutate(identity, "renew", {"reset_usage": True})
        self.store.begin_epoch(identity)

    def test_disable_enable_revocation_and_other_device(self):
        first, _ = self.create()
        second, _ = self.create()
        self.store.mutate(first, "disable", {})
        self.assertEqual(self.store.status(first)["status"], "disabled")
        self.store.mutate(first, "enable", {})
        self.store.mutate(first, "revoke", {})
        for action, data in (("enable", {}), ("renew", {"reset_usage": True})):
            with self.assertRaises(Error):
                self.store.mutate(first, action, data)
        self.assertEqual(self.store.status(first)["status"], "revoked")
        self.assertEqual(self.store.status(second)["status"], "active")

    def test_renew_preserves_unspecified_policy_and_usage(self):
        identity, _ = self.create()
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 100, 50)
        self.store.mutate(identity, "renew", {"quota_bytes": 2000})
        status = self.store.status(identity)
        self.assertEqual((status["used_bytes"], status["validity_seconds"]), (150, 60))
        with self.assertRaises(Error):
            self.store.mutate(identity, "renew", {"reset_usage": True})
        self.store.mutate(identity, "renew", {"validity_seconds": 120})
        self.assertEqual(self.store.status(identity)["expires_at"], stamp(1800000120))

    def test_absolute_expiry_earlier_than_first_use_deadline(self):
        identity, _ = self.create(expires_at=stamp(self.clock[0] + 20))
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 1, 0)
        self.assertEqual(self.store.status(identity)["expires_at"], stamp(self.clock[0] + 20))
        self.clock[0] += 20
        self.assertEqual(self.store.status(identity)["status"], "expired")

    def test_enforcement_is_fresh_and_revision_scoped(self):
        identity, _ = self.create()
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 10, 10)
        self.store.acknowledge(identity, self.clock[0] + 8)
        self.assertEqual(self.store.status(identity)["enforcement"], "available")
        self.assertTrue(self.store.status(identity)["online"])
        self.store.mutate(identity, "disable", {})
        self.assertEqual(self.store.status(identity)["enforcement"], "pending")
        self.assertFalse(self.store.status(identity)["online"])
        self.clock[0] += 8
        self.assertEqual(self.store.status(identity)["enforcement"], "unavailable")

    def test_endpoint_mode_persists_without_changing_transport_or_accounting(self):
        identity, token = self.create(core_version="1.14.7", endpoint_mode="direct_ip")
        self.assertEqual(self.store.status(identity)["endpoint_mode"], "direct_ip")
        epoch, _ = self.store.begin_epoch(identity)
        self.store.account(identity, epoch, 11, 17)
        self.store.acknowledge(identity, self.clock[0]+7, "synthetic-config")
        before = self.store.get(identity)
        device, replacement = self.store.mutate(identity, "endpoint-mode", {"endpoint_mode":"default"})
        self.assertIsNone(replacement)
        self.assertEqual(device["endpoint_mode"], "default")
        self.assertEqual(self.store.get(identity), before)
        self.assertEqual(self.store.authenticate(token), identity)
        self.store.mutate(identity, "endpoint-mode", {"endpoint_mode":"direct_ip"})
        self.assertEqual(self.store.get(identity), before)
        reopened=Store(self.root, clock=lambda: self.clock[0], monotonic=lambda: self.clock[0])
        try:
            self.assertEqual(reopened.status(identity)["endpoint_mode"],"direct_ip")
            self.assertEqual(reopened.get(identity),before)
        finally:
            reopened.close()
        other, _=self.create(core_version="1.14.7")
        self.assertEqual(self.store.status(other)["endpoint_mode"],"default")
        self.store.mutate(identity,"revoke",{})
        with self.assertRaises(Error):
            self.store.mutate(identity,"endpoint-mode",{"endpoint_mode":"default"})

    def test_endpoint_mode_validation_and_corrupt_metadata(self):
        for mode in (None, True, 1, [], {}, "domain", "1.2.3.4", "https://example.com"):
            with self.subTest(mode=mode), self.assertRaises(Error):
                self.create(core_version="1.14.7",endpoint_mode=mode)
        with self.assertRaises(Error):
            self.create(endpoint_mode="direct_ip")
        identity,_=self.create(core_version="1.14.7")
        before=self.store.get(identity)
        for data in ({}, {"endpoint_mode":"wrong"}, {"endpoint_mode":"direct_ip","reset_usage":True}):
            with self.assertRaises(Error):
                self.store.mutate(identity,"endpoint-mode",data)
        self.assertEqual(self.store.get(identity),before)
        self.store.db.execute("INSERT INTO meta VALUES (?,?)",("endpoint_mode_v1:"+identity,"invalid"))
        self.assertEqual(self.store.status(identity)["endpoint_mode"],"unknown")
        self.store.mutate(identity,"endpoint-mode",{"endpoint_mode":"default"})
        self.assertEqual(self.store.status(identity)["endpoint_mode"],"default")

    def test_validation_versions_limits_and_dates(self):
        invalid = [{"quota_bytes": True}, {"quota_bytes": 0}, {"quota_bytes": 2**61}, {"validity_seconds": -1},
                   {"platform": "desktop"}, {"core_version": "1.13.0"}, {"core_version": "1.12.1-alpha"},
                   {"core_version": "1.11.9"}, {"core_version": "2.0.0"}, {"label": "x\n"},
                   {"label": "x" * 81}, {"expires_at": "2026-01-01"}, {"expires_at": "nan"}, {"uuid": "no"}]
        for change in invalid:
            with self.subTest(field=next(iter(change))):
                with self.assertRaises(Error):
                    validate_create(dict(REQUEST, **change))
        self.assertEqual(validate_create(dict(REQUEST, core_version="v1.12.5+test"))["core_version"], "1.12.5")

    def test_duplicate_json_and_nonfinite_numbers(self):
        for text in ('{"a":1,"a":2}', '{"x":NaN}', '[1]', '{"x":' + '[' * 1200):
            with self.assertRaises(Error):
                private.decode(text)

    def test_permissions_symlinks_and_exclusive_creation(self):
        target = self.root / "secret"
        private.write_new(target, "synthetic")
        with self.assertRaises(Error):
            private.write_new(target, "replacement")
        link = self.root / "symlink"
        link.symlink_to(target)
        with self.assertRaises(Error):
            private.read(link)
        target.chmod(0o644)
        with self.assertRaises(Error):
            private.read(target)
        with self.assertRaises(Error):
            Store.initialize(self.root)

    def test_capacity_is_bounded_and_only_closed_revoked_slots_reusable(self):
        for _ in range(20):
            identity, _ = self.create()
        with self.assertRaises(Error):
            self.create()
        original = self.store.get(identity)
        epoch, _ = self.store.begin_epoch(identity)
        self.store.mutate(identity, "revoke", {})
        with self.assertRaises(Error):
            self.create()
        self.store.close_epoch(identity, epoch)
        replacement, _ = self.create()
        row = self.store.get(replacement)
        self.assertEqual(row["slot"], original["slot"])
        self.assertTrue(row["transport_id"] != original["transport_id"], "Revoked transport credential reused")
        self.assertEqual(self.store.status(identity)["status"], "revoked")

    def test_transaction_rolls_back_credential_issue_on_publish_failure(self):
        with self.assertRaises(OSError):
            with self.store.transaction():
                self.create()
                raise OSError("synthetic failure")
        self.assertEqual(self.store.listing(), [])

    def test_wall_clock_rollback_cannot_freeze_enforcement_freshness(self):
        self.store.close()
        monotonic = [100.0]
        self.store = Store.initialize(self.root / "separate-clocks", clock=lambda: self.clock[0],
                                      monotonic=lambda: monotonic[0])
        identity, _ = self.create()
        self.store.begin_epoch(identity)
        self.store.acknowledge(identity, self.clock[0] + 8)
        self.clock[0] -= 100
        monotonic[0] += 9
        self.assertEqual(self.store.status(identity)["enforcement"], "unavailable")

    def test_concurrent_duplicate_counter_samples_do_not_double_charge(self):
        from concurrent.futures import ThreadPoolExecutor
        identity, _ = self.create()
        epoch, _ = self.store.begin_epoch(identity)
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda _: self.store.account(identity, epoch, 100, 200), range(32)))
        self.assertEqual(self.store.status(identity)["used_bytes"], 300)


if __name__ == "__main__":
    unittest.main()
