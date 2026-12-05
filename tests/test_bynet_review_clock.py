"""Cross-policy clock regressions using newly initialized, synthetic SQLite state."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest

from backend.bynet.errors import Error
from backend.bynet.state import Store, stamp


class ClockScopeReview(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.wall = 1_800_000_000.0
        self.monotonic = 1_000.0
        self.boot = "synthetic-boot-a"
        self.clocks = {"clock": lambda: self.wall, "monotonic": lambda: self.monotonic, "boot_id": lambda: self.boot}
        self.store = Store.initialize(self.root, **self.clocks)
        self.addCleanup(lambda: self.store.close())

    def enroll(self, label, *, activate=True, **policy):
        request = {"owner_label": "fixture", "label": label, "core_version": "1.12.0",
                   "platform": "android", **policy}
        status, _ = self.store.create(request)
        identity = status["id"]
        if activate:
            epoch, _ = self.store.begin_epoch(identity)
            self.store.account(identity, epoch, 10, 5)
            self.store.close_epoch(identity, epoch)
        return identity

    def restart(self, wall_change, new_monotonic, *, new_boot=True):
        self.store.close()
        self.wall += wall_change
        if new_boot:
            self.boot = "synthetic-boot-b"
        self.monotonic = new_monotonic
        self.store = Store(self.root, **self.clocks)

    def can_admit(self, identity, expected_usage):
        self.assertEqual(self.store.status(identity)["used_bytes"], expected_usage)
        try:
            epoch, _ = self.store.begin_epoch(identity)
        except Error as exc:
            self.fail(f"Clock recovery denied an eligible device ({exc.code})")
        self.store.close_epoch(identity, epoch)

    def cannot_admit(self, identity):
        with self.assertRaises(Error, msg="An uncertain or elapsed deadline admitted a new epoch"):
            self.store.begin_epoch(identity)

    def test_quota_only_survives_clean_reboot(self):
        device = self.enroll("bytes only", quota_bytes=1000)
        # A normal reboot resets uptime. Wall time advanced and this device
        # had neither an absolute deadline nor a first-use validity duration.
        self.restart(wall_change=60, new_monotonic=5)
        self.can_admit(device, expected_usage=15)
        self.assertEqual(self.store.status(device)["remaining_bytes"], 985)

    def test_advancing_wall_after_clean_reboot_retains_future_deadlines(self):
        relative = self.enroll("activated duration", validity_seconds=600, quota_bytes=1000)
        absolute = self.enroll("absolute cap", expires_at=stamp(self.wall + 900), quota_bytes=1000)
        before = {i: self.store.status(i) for i in (relative, absolute)}
        self.restart(wall_change=60, new_monotonic=5)
        for label, identity in (("relative", relative), ("absolute", absolute)):
            with self.subTest(policy=label):
                current = self.store.status(identity)
                self.assertEqual(current["status"], "active")
                self.assertEqual(current["expires_at"], before[identity]["expires_at"])
                self.assertEqual(current["activated_at"], before[identity]["activated_at"])
                self.assertEqual(current["remaining_bytes"], 985)
                self.can_admit(identity, expected_usage=15)

    def test_same_boot_outage_past_first_use_deadline_denies(self):
        device = self.enroll("first use", validity_seconds=10)
        self.wall += 9
        self.monotonic += 9
        deadline = self.store.status(device)["expires_at"]
        self.restart(wall_change=-3600, new_monotonic=self.monotonic + 30, new_boot=False)
        self.cannot_admit(device)
        status = self.store.status(device)
        self.assertEqual(status["expires_at"], deadline)
        self.assertEqual(status["used_bytes"], 15)

    def test_clock_ambiguity_is_scoped_to_time_dependent_policies(self):
        byte_policy = self.enroll("bytes only", quota_bytes=1000)
        no_limits = self.enroll("unlimited")
        duration = self.enroll("duration", validity_seconds=60)
        absolute = self.enroll("absolute", activate=False, expires_at=stamp(self.wall + 60))
        fresh = self.enroll("unused duration", activate=False, validity_seconds=60)
        # Uptime and wall both regressed. Neither measures downtime reliably.
        self.restart(wall_change=-3600, new_monotonic=5)
        self.cannot_admit(duration)
        self.cannot_admit(absolute)
        for label, identity, usage in (("bytes", byte_policy, 15), ("unlimited", no_limits, 15),
                                       ("unused duration", fresh, 0)):
            with self.subTest(policy=label):
                self.can_admit(identity, usage)


    def test_new_boot_with_higher_uptime_never_adds_unrelated_elapsed_time(self):
        device = self.enroll("later uptime", validity_seconds=600)
        deadline = self.store.status(device)["expires_at"]
        self.restart(wall_change=30, new_monotonic=100000)
        self.assertEqual(self.store.now(), self.wall)
        self.can_admit(device, expected_usage=15)
        self.assertEqual(self.store.status(device)["expires_at"], deadline)

    def test_same_boot_rollback_keeps_still_valid_time_without_reset(self):
        device = self.enroll("same boot", validity_seconds=60)
        baseline = self.store.status(device)
        self.restart(wall_change=-3600, new_monotonic=self.monotonic + 20, new_boot=False)
        self.can_admit(device, expected_usage=15)
        current = self.store.status(device)
        self.assertFalse(current["time_uncertain"])
        self.assertEqual(current["activated_at"], baseline["activated_at"])
        self.assertEqual(current["expires_at"], baseline["expires_at"])

    def test_legacy_observation_without_boot_cannot_reuse_uptime(self):
        timed = self.enroll("old metadata", validity_seconds=300)
        quota = self.enroll("old quota", quota_bytes=1000)
        with self.store.transaction():
            self.store.db.execute("DELETE FROM meta WHERE key='clock_boot_id'")
        self.restart(wall_change=-20, new_monotonic=1_000_000)
        self.cannot_admit(timed)
        self.can_admit(quota, expected_usage=15)
        self.assertTrue(self.store.status(timed)["time_uncertain"])
        self.assertFalse(self.store.status(quota)["accounting_uncertain"])

    def test_slow_wall_read_cannot_move_policy_time_into_the_future(self):
        def slow_wall():
            self.wall += 2
            self.monotonic += 2
            return self.wall
        self.store.clock = slow_wall
        self.assertEqual(self.store.now(), self.wall)
        self.store.clock = self.clocks["clock"]
        self.wall += 1
        self.monotonic += 1
        self.assertEqual(self.store.now(), self.wall)

    def test_other_store_observes_committed_clock_tuple(self):
        other = Store(self.root, **self.clocks)
        self.addCleanup(other.close)
        started = threading.Event()
        measured = threading.Event()

        def wall_after_lock():
            measured.set()
            return self.wall

        def observe():
            started.set()
            return other.now()

        other.clock = wall_after_lock
        initial_wall = self.wall
        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.store.transaction():
                self.wall += 120
                self.monotonic += 5
                self.assertEqual(self.store.now(), initial_wall + 120)
                waiting = pool.submit(observe)
                self.assertTrue(started.wait(1))
                self.assertFalse(measured.wait(.05), "Second store sampled an uncommitted clock state")
                self.wall -= 3600
                self.monotonic += 2
            self.assertEqual(waiting.result(timeout=3), initial_wall + 122)
        with other.transaction():
            snapshot = dict(other.db.execute("SELECT key,value FROM meta WHERE key LIKE 'clock%'"))
        self.assertEqual(float(snapshot["clock"]), initial_wall + 122)
        self.assertEqual(float(snapshot["clock_mono"]), self.monotonic)
        self.assertEqual(snapshot["clock_boot_id"], self.boot)
