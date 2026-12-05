"""Process-crash accounting acceptance, strictly temporary synthetic databases.

SIGKILL is sent only to a child spawned and owned by this test. No real
profiles, worker, host firewall, network access, production paths or power cut.
"""
import contextlib
import multiprocessing as mp
from pathlib import Path
import signal
import sqlite3
import tempfile
import time
import unittest

from backend.bynet import admission
from backend.bynet.errors import Error
from backend.bynet.state import Store

WALL = 1800000000.0
MONO = 1000.0
BOOT = "synthetic-boot-a"
OTHER_BOOT = "synthetic-boot-b"
HASH = "a" * 64
PORT = 21440
REQUEST = dict(owner_label="synthetic", label="synthetic", platform="android",
               core_version="1.14.7", quota_bytes=1000, validity_seconds=600)


def open_store(root, *, wall=WALL, mono=MONO, boot=BOOT):
    return Store(root, clock=lambda: wall, monotonic=lambda: mono, boot_id=lambda: boot)


def pause_at_cutpoint(ready):
    ready.send("cutpoint")
    # No shared semaphore: a killed process can retain an IPC lock.
    time.sleep(20)
    raise RuntimeError("synthetic cutpoint timed out")


def crash_child(root, identity, epoch, port, phase, ready):
    """Only receives a temporary fixture path and synthetic identifiers."""
    store = open_store(root, wall=WALL + 1, mono=MONO + 1)
    try:
        gate = admission.Gate(store, PORT, HASH)
        if phase == "before_grant_commit":
            original = store.invalidate_untouched

            def pause_before_commit(value):
                original(value)
                pause_at_cutpoint(ready)
            store.invalidate_untouched = pause_before_commit
            gate.grant(port)
        elif phase == "after_grant_commit":
            gate.grant(port)
            pause_at_cutpoint(ready)
        elif phase == "before_sample_commit":
            with store.transaction():
                store.account(identity, epoch, 30, 40)
                pause_at_cutpoint(ready)
        elif phase == "after_sample_commit":
            store.account(identity, epoch, 30, 40)
            pause_at_cutpoint(ready)
        elif phase == "before_recovery_commit":
            with store.transaction():
                store.recover(gated=True)
                pause_at_cutpoint(ready)
        elif phase == "after_recovery_commit":
            store.recover(gated=True)
            pause_at_cutpoint(ready)
        else:
            raise ValueError("invalid synthetic phase")
    finally:
        store.close()
        ready.close()


class CrashDurabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-crash-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def enroll(self, *, measured=False, quota=1000, validity=600):
        store = Store.initialize(self.root, clock=lambda: WALL, monotonic=lambda: MONO,
                                 boot_id=lambda: BOOT)
        try:
            device, _ = store.create(dict(REQUEST, quota_bytes=quota, validity_seconds=validity))
            identity = device["id"]
            epoch, _ = store.begin_epoch(identity, preflight=True)
            store.expose_epoch(identity, epoch, gated=True)
            store.account(identity, epoch, 0, 0)
            store.acknowledge(identity, WALL + 7, HASH)
            port = PORT + store.get(identity)["slot"]
            if measured:
                admission.Gate(store, PORT, HASH).grant(port)
                store.account(identity, epoch, 12, 34)
            initial = store.get(identity)
            return identity, epoch, port, initial
        finally:
            store.close()

    def crash(self, identity, epoch, port, phase):
        ctx = mp.get_context("spawn")
        receive, send = ctx.Pipe(duplex=False)
        child = ctx.Process(target=crash_child, args=(self.root, identity, epoch, port,
                                                     phase, send))
        child.start()
        send.close()
        try:
            self.assertTrue(receive.poll(8), "child never reached synthetic cutpoint")
            self.assertEqual(receive.recv(), "cutpoint")
            self.assertTrue(child.is_alive())
            child.kill()
            child.join(8)
            self.assertFalse(child.is_alive())
            self.assertEqual(child.exitcode, -signal.SIGKILL)
        finally:
            if child.is_alive():
                child.kill()
                child.join(8)
            receive.close()
            child.close()

    @contextlib.contextmanager
    def recovered(self, *, wall=WALL + 10, mono=5, boot=OTHER_BOOT):
        store = open_store(self.root, wall=wall, mono=mono, boot=boot)
        try:
            self.assertEqual(store.db.execute("PRAGMA quick_check").fetchone()[0], "ok")
            store.recover(gated=True)
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM epochs WHERE closed=0").fetchone()[0], 0)
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM meta WHERE key GLOB 'untouched:*' OR key GLOB 'preflight:*'").fetchone()[0], 0)
            yield store
        finally:
            store.close()

    def test_kill_before_grant_commit_preserves_unused_quota(self):
        i, e, p, initial = self.enroll()
        self.crash(i, e, p, "before_grant_commit")
        with self.recovered() as store:
            row = store.get(i)
            self.assertEqual((row["used_bytes"], row["reserved_bytes"], row["fault"],
                              row["time_fault"], row["accounting_uncertain"]), (0, 0, 0, 0, 0))
            self.assertIsNone(row["activated_at"])
            self.assertIsNone(row["current_epoch"])
            next_epoch, _ = store.begin_epoch(i, preflight=True)
            self.assertNotEqual(next_epoch, e)

    def test_kill_after_grant_commit_never_invents_activation_or_refunds(self):
        i, e, p, _ = self.enroll()
        self.crash(i, e, p, "after_grant_commit")
        with self.recovered() as store:
            row = store.get(i)
            self.assertEqual((row["used_bytes"], row["reserved_bytes"], row["fault"],
                              row["time_fault"], row["accounting_uncertain"]), (0, 1000, 1, 1, 1))
            self.assertIsNone(row["activated_at"])
            self.assertEqual(store.status(i)["remaining_bytes"], 0)
            with self.assertRaises(Error):
                store.begin_epoch(i)

    def check_sample_crash(self, phase, up, down):
        i, e, p, before = self.enroll(measured=True)
        self.crash(i, e, p, phase)
        with self.recovered() as store:
            row = store.get(i)
            self.assertEqual(row["used_bytes"], up + down)
            self.assertEqual(row["reserved_bytes"], 1000 - up - down)
            self.assertEqual(row["activated_at"], before["activated_at"])
            self.assertEqual(store.expiry(row), Store.expiry(before))
            self.assertTrue(row["accounting_uncertain"])
            status = store.status(i)
            self.assertEqual((status["upload_bytes"], status["download_bytes"]), (up, down))
            self.assertEqual(status["remaining_bytes"], 0)
            self.assertIsNone(row["current_epoch"])
            store.recover(gated=True)
            self.assertEqual(store.get(i), row)
            with self.assertRaises(Error):
                store.begin_epoch(i)
            # An explicitly authorized synthetic +1 allowance does not free
            # the previously held headroom or reset measured consumption.
            store.mutate(i, "renew", {"quota_bytes": 1001})
            self.assertEqual(store.status(i)["remaining_bytes"], 1)
            self.assertEqual(store.get(i)["reserved_bytes"], row["reserved_bytes"])
            self.assertEqual(store.get(i)["used_bytes"], up + down)
            self.assertEqual(store.expiry(store.get(i)), Store.expiry(before))

    def test_kill_before_sample_commit_retains_last_durable_sample(self):
        self.check_sample_crash("before_sample_commit", 12, 34)

    def test_kill_after_sample_commit_retains_both_directions(self):
        self.check_sample_crash("after_sample_commit", 30, 40)

    def check_recovery_crash(self, phase):
        i, e, p, before = self.enroll(measured=True)
        self.crash(i, e, p, phase)
        with self.recovered() as store:
            row = store.get(i)
            self.assertEqual((row["used_bytes"], row["reserved_bytes"]), (46, 954))
            self.assertEqual(row["activated_at"], before["activated_at"])
            self.assertIsNone(row["current_epoch"])
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM epochs").fetchone()[0], 1)
            store.recover(gated=True)
            self.assertEqual(store.get(i), row)

    def test_kill_during_uncommitted_recovery_replays_safely(self):
        self.check_recovery_crash("before_recovery_commit")

    def test_kill_after_recovery_commit_is_idempotent(self):
        self.check_recovery_crash("after_recovery_commit")

    def test_unlimited_activated_profile_preserves_expiry_after_crash(self):
        i, e, p, before = self.enroll(measured=True, quota=None)
        self.crash(i, e, p, "after_sample_commit")
        with self.recovered() as store:
            row = store.get(i)
            self.assertEqual(row["used_bytes"], 70)
            self.assertEqual(row["reserved_bytes"], 0)
            self.assertEqual(store.expiry(row), Store.expiry(before))
            self.assertTrue(row["accounting_uncertain"])
            self.assertFalse(row["fault"])
            store.begin_epoch(i)

    def test_reboot_clock_rollback_never_extends_activated_profile(self):
        i, e, p, before = self.enroll(measured=True, quota=None)
        self.crash(i, e, p, "after_sample_commit")
        with self.recovered(wall=WALL - 1) as store:
            row = store.get(i)
            self.assertEqual(row["used_bytes"], 70)
            self.assertEqual(store.expiry(row), Store.expiry(before))
            self.assertTrue(row["time_fault"])
            with self.assertRaises(Error):
                store.begin_epoch(i)


if __name__ == "__main__":
    unittest.main()
