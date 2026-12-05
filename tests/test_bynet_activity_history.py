"""Deterministic synthetic-only tests; no Store, operational data or network."""
import json
import contextlib
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from scripts import bynet_activity_history as history


DEVICE = "a" * 32
EPOCH = "b" * 32
SECOND = "c" * 32


def writer_probe(path, output):
    db = sqlite3.connect(path, timeout=0)
    try:
        db.execute("BEGIN IMMEDIATE")
        output.put("unexpected_write_lock")
    except sqlite3.OperationalError:
        output.put("blocked")
    finally:
        db.close()


def hold_writer(path, ready, release):
    db = sqlite3.connect(path, timeout=1)
    try:
        db.execute("BEGIN IMMEDIATE")
        ready.set()
        if not release.wait(5):
            raise RuntimeError("synthetic writer timeout")
        db.rollback()
    finally:
        db.close()


class ActivityHistoryTests(unittest.TestCase):
    def setUp(self):
        # All files, including the source and lock probes, are synthetic.
        self.temp = tempfile.TemporaryDirectory(prefix="activity-history-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("source", "history"):
            (self.root / name).mkdir(mode=0o700)
        self.source = self.root / "source/state.sqlite3"
        self.target = self.root / "history/history.sqlite3"
        db = sqlite3.connect(self.source)
        db.executescript("""
            PRAGMA user_version=1;
            CREATE TABLE devices (
                id TEXT PRIMARY KEY, last_seen_at REAL, activated_at REAL,
                disabled INTEGER, revoked INTEGER, fault INTEGER, time_fault INTEGER,
                accounting_uncertain INTEGER, lease_until REAL, revision INTEGER,
                runtime_revision INTEGER, used_bytes INTEGER DEFAULT 0,
                transport_id TEXT DEFAULT 'synthetic-excluded',
                label TEXT DEFAULT 'synthetic-excluded', token_hash TEXT DEFAULT 'synthetic-excluded');
            CREATE TABLE epochs (id TEXT PRIMARY KEY, device_id TEXT, up INTEGER,
                down INTEGER, closed INTEGER, uncertain INTEGER);
        """)
        db.execute("INSERT INTO devices(id,last_seen_at,activated_at,disabled,revoked,fault,"
                   "time_fault,accounting_uncertain,lease_until,revision,runtime_revision) "
                   "VALUES (?,990,900,0,0,0,0,0,1008,1,1)", (DEVICE,))
        db.execute("INSERT INTO epochs VALUES (?,?,100,200,0,0)", (EPOCH, DEVICE))
        db.commit()
        db.close()
        self.source.chmod(0o600)

    def edit(self, sql, args=()):
        with contextlib.closing(sqlite3.connect(self.source)) as db:
            with db:
                db.execute(sql, args)

    def tick(self, wall=1000, mono=None, boot="synthetic-boot", **kwargs):
        clock = history.ObservationClock(wall, wall if mono is None else mono, boot)
        return history.sample(self.source, self.target, clock, **kwargs)

    def report(self, **kwargs):
        return history.report(self.target, DEVICE, **kwargs)

    def latest(self):
        return self.report()["intervals"][0]

    def counters(self, up, down):
        self.edit("UPDATE epochs SET up=?,down=? WHERE id=?", (up, down, EPOCH))

    def test_baseline_excludes_prior_bytes_and_identifiers(self):
        self.assertEqual(self.tick(), "recorded")
        report = self.report()
        self.assertEqual(report["last_lifetime_epoch_sums"], {"upload": 100, "download": 200})
        self.assertIsNone(self.latest()["upload"])
        self.assertEqual(self.latest()["reasons"], ["baseline"])
        self.assertEqual(self.latest()["start"], self.latest()["end"])
        for forbidden in (DEVICE, EPOCH, "synthetic-excluded", "transport_id", "label", "token_hash"):
            self.assertNotIn(forbidden, json.dumps(report))

    def test_both_directions_repeated_sample_and_restart(self):
        self.tick()
        self.counters(107, 211)
        self.tick(1060)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (7, 11))
        self.assertEqual(self.latest()["evidence"], "activity_observed")
        before = self.target.read_bytes()
        self.assertEqual(self.tick(1060), "unchanged")
        self.assertEqual(self.target.read_bytes(), before)
        # Each call closes all connections: persisted checkpoint survives restart.
        self.counters(110, 211)
        self.tick(1120)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (3, 0))
        self.counters(110, 216)
        self.tick(1180)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (0, 5))

    def test_reset_closed_epoch_and_new_epoch(self):
        self.tick()
        self.edit("UPDATE devices SET used_bytes=0,activated_at=NULL,revision=2")
        self.edit("UPDATE epochs SET closed=1")
        self.edit("INSERT INTO epochs VALUES (?,?,13,17,0,0)", (SECOND, DEVICE))
        self.tick(1060)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (13, 17))
        self.assertEqual(self.report()["last_lifetime_epoch_sums"], {"upload": 113, "download": 217})

    def test_no_traffic_is_not_offline_and_sparse_idle(self):
        self.tick()
        self.tick(1060)
        self.tick(1120)
        self.tick(1180)
        report = self.report()
        self.assertEqual(len(report["intervals"]), 2)
        self.assertEqual(self.latest()["evidence"], "no_observed_traffic")
        self.assertEqual((self.latest()["start"], self.latest()["end"]), (1000, 1180))
        self.assertEqual(self.latest()["end_observation"]["enforcement"], "unavailable")
        self.assertNotIn("offline", json.dumps(report))
        self.assertNotIn("online", json.dumps(report))

    def test_stale_pending_faulted_and_revoked(self):
        self.tick()
        self.edit("UPDATE devices SET lease_until=1068,runtime_revision=0")
        self.tick(1060)
        self.assertEqual(self.latest()["end_observation"]["enforcement"], "pending")
        self.edit("UPDATE devices SET revoked=1,disabled=1,fault=1,revision=2")
        self.tick(1120)
        self.assertEqual(self.latest()["end_observation"]["revoked"], 1)
        self.assertEqual(self.latest()["end_observation"]["enforcement"], "unavailable")
        self.counters(101, 202)
        self.tick(1180)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (1, 2))

    def test_gap_does_not_attribute_bytes_and_recovers(self):
        self.tick()
        self.counters(200, 300)
        self.tick(1300)
        self.assertIn("sample_gap", self.latest()["reasons"])
        self.assertIsNone(self.latest()["upload"])
        self.counters(203, 305)
        self.tick(1360)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (3, 5))
        self.assertTrue(self.report()["history_incomplete"])

    def test_clock_backwards_reboot_and_forward_jump(self):
        for wall, mono, boot, reason in ((999, 1060, "synthetic-boot", "clock_discontinuity"),
                                       (1060, 1, "new-boot", "reboot"),
                                       (100000, 1060, "synthetic-boot", "clock_discontinuity")):
            with self.subTest(reason=reason, wall=wall):
                if self.target.exists():
                    self.target.unlink()
                self.tick()
                self.tick(wall, mono, boot)
                self.assertIn(reason, self.latest()["reasons"])
                self.assertIsNone(self.latest()["download"])
                self.assertEqual(self.latest()["end_observation"]["enforcement"], "unknown")

    def test_unavailable_missing_and_recovery(self):
        self.tick()
        with mock.patch.object(history, "read_source", side_effect=OSError("sensitive-do-not-print")):
            self.assertEqual(self.tick(1060), "source_unavailable")
        self.assertIn("source_unavailable", self.latest()["reasons"])
        self.assertFalse(self.report()["source_available"])
        self.counters(150, 260)
        self.tick(1120)
        self.assertIn("observation_gap", self.latest()["reasons"])
        self.assertIsNone(self.latest()["upload"])
        self.edit("DELETE FROM epochs")
        self.edit("DELETE FROM devices")
        self.tick(1180)
        self.assertIn("device_missing", self.latest()["reasons"])
        self.assertEqual(self.report()["last_lifetime_epoch_sums"], {"upload": 150, "download": 260})

    def test_retry_transient_contention_records_real_deltas(self):
        self.tick()
        self.counters(107, 211)
        real_snapshot = history.read_source(self.source)
        with mock.patch.object(history, "read_source", side_effect=[
                history.SourceBusy("source_busy"), real_snapshot]) as read,                 mock.patch.object(history.time, "sleep") as sleep:
            self.assertEqual(self.tick(1060), "recorded")
        self.assertEqual(read.call_count, 2)
        sleep.assert_called_once_with(history.SOURCE_RETRY_DELAYS[0])
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (7, 11))

    def test_retry_exhaustion_preserves_unknown_and_next_gap(self):
        self.tick()
        self.counters(150, 260)
        with mock.patch.object(history, "read_source", side_effect=history.SourceBusy("source_busy")) as read,                 mock.patch.object(history.time, "sleep") as sleep:
            self.assertEqual(self.tick(1060), "source_unavailable")
        self.assertEqual(read.call_count, 1 + len(history.SOURCE_RETRY_DELAYS))
        self.assertEqual(sleep.call_count, len(history.SOURCE_RETRY_DELAYS))
        self.assertLessEqual(sum(history.SOURCE_RETRY_DELAYS), 1.0)
        self.assertIsNone(self.latest()["upload"])
        self.assertFalse(self.report()["source_available"])
        self.assertEqual(self.tick(1120), "recorded")
        self.assertIn("observation_gap", self.latest()["reasons"])
        self.assertIsNone(self.latest()["download"])

    def test_permanent_source_error_is_not_retried(self):
        self.tick()
        with mock.patch.object(history, "read_source", side_effect=history.HistoryError("unsafe_path")) as read,                 mock.patch.object(history.time, "sleep") as sleep:
            self.assertEqual(self.tick(1060), "source_unavailable")
        self.assertEqual(read.call_count, 1)
        sleep.assert_not_called()
        self.assertIsNone(self.latest()["upload"])

    def test_real_writer_collision_is_classified_as_retryable(self):
        # A separate process holds a SQLite reserved lock until signaled.
        ctx = multiprocessing.get_context("spawn")
        ready, release = ctx.Event(), ctx.Event()
        child = ctx.Process(target=hold_writer, args=(str(self.source), ready, release))
        child.start()
        try:
            self.assertTrue(ready.wait(5))
            with self.assertRaises(history.SourceBusy):
                history.read_source(self.source)

            def release_on_retry(delay):
                self.assertEqual(delay, history.SOURCE_RETRY_DELAYS[0])
                release.set()
                child.join(5)
                self.assertFalse(child.is_alive())

            with mock.patch.object(history.time, "sleep", side_effect=release_on_retry) as sleep:
                self.assertIn(DEVICE, history.read_source_with_retry(self.source))
            sleep.assert_called_once()
        finally:
            release.set()
            child.join(5)
            if child.is_alive():
                child.terminate()
                child.join()
        self.assertEqual(child.exitcode, 0)
        self.assertIn(DEVICE, history.read_source_with_retry(self.source))

    def test_counter_rollback_even_when_total_increases(self):
        self.tick()
        self.counters(99, 200)
        self.edit("INSERT INTO epochs VALUES (?,?,500,500,0,0)", (SECOND, DEVICE))
        self.tick(1060)
        self.assertIn("counter_rollback", self.latest()["reasons"])
        self.assertIsNone(self.latest()["upload"])
        self.counters(101, 203)
        self.tick(1120)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (2, 3))

    def test_epoch_disappearance_even_when_sum_increases(self):
        self.tick()
        self.edit("DELETE FROM epochs")
        self.edit("INSERT INTO epochs VALUES (?,?,500,500,0,0)", (SECOND, DEVICE))
        self.tick(1060)
        self.assertIn("epoch_disappeared", self.latest()["reasons"])
        self.assertIsNone(self.latest()["upload"])

    def test_accounting_and_time_uncertainty(self):
        self.tick()
        self.edit("UPDATE epochs SET uncertain=1")
        self.edit("UPDATE devices SET accounting_uncertain=1,time_fault=1")
        self.tick(1060)
        self.assertEqual(self.latest()["reasons"], ["accounting_uncertain", "time_uncertain"])
        self.assertIsNone(self.latest()["download"])

    def test_permissions_symlinks_hardlinks_and_separate_state(self):
        self.source.chmod(0o644)
        with self.assertRaises(history.HistoryError):
            history.read_source(self.source)
        self.source.chmod(0o600)
        alias = self.source.parent / "alias"
        alias.symlink_to(self.source)
        with self.assertRaises(history.HistoryError):
            history.read_source(alias)
        alias.unlink()
        os.link(self.source, alias)
        with self.assertRaises(history.HistoryError):
            history.read_source(self.source)
        alias.unlink()
        self.source.parent.chmod(0o755)
        with self.assertRaises(history.HistoryError):
            history.read_source(self.source)
        self.source.parent.chmod(0o700)
        with self.assertRaises(history.HistoryError):
            history.sample(self.source, self.source, history.ObservationClock(1000, 1000, "test"))
        self.target.symlink_to(self.source)
        with self.assertRaises(history.HistoryError):
            self.tick()

    def test_wal_and_sidecars_rejected_without_changes(self):
        self.edit("PRAGMA journal_mode=WAL")
        before = self.source.read_bytes()
        names = sorted(p.name for p in self.source.parent.iterdir())
        with self.assertRaises(history.HistoryError):
            history.read_source(self.source)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(sorted(p.name for p in self.source.parent.iterdir()), names)
        self.edit("PRAGMA journal_mode=DELETE")
        sidecar = Path(str(self.source) + "-journal")
        sidecar.write_bytes(b"synthetic")
        sidecar.chmod(0o600)
        with self.assertRaises(history.HistoryError):
            history.read_source(self.source)

    def test_bound_schema_and_invalid_data(self):
        for sql in ("PRAGMA user_version=2", "UPDATE epochs SET up=-1",
                    "UPDATE epochs SET down=1.5", "UPDATE devices SET revoked=2",
                    "UPDATE devices SET last_seen_at='bad'"):
            with self.subTest(sql=sql):
                original = self.source.read_bytes()
                self.edit(sql)
                with self.assertRaises(history.HistoryError):
                    history.read_source(self.source)
                self.source.write_bytes(original)
        with mock.patch.object(history, "MAX_EPOCHS", 0):
            with self.assertRaises(history.HistoryError):
                history.read_source(self.source)
        with mock.patch.object(history, "MAX_DEVICES", 0):
            with self.assertRaises(history.HistoryError):
                history.read_source(self.source)

    def test_retention_keeps_baselines_and_revocations(self):
        self.tick()
        self.edit("UPDATE devices SET revoked=1")
        later = 1000 + 31 * 86400
        self.tick(later)  # gap: do not prune on a discontinuity
        self.tick(later + 60)
        self.assertEqual(len(self.report()["intervals"]), 2)
        self.assertEqual(self.report()["last_lifetime_epoch_sums"], {"upload": 100, "download": 200})
        self.assertEqual(self.report()["last_observation"]["revoked"], 1)
        self.assertTrue(all(i["end"] >= later - 30 * 86400 for i in self.report()["intervals"]))

    def test_no_source_changes_and_readonly_report(self):
        before = self.source.read_bytes()
        info = self.source.stat()
        self.tick()
        self.tick(1060)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(self.source.stat().st_mtime_ns, info.st_mtime_ns)
        self.assertEqual(self.source.stat().st_mode, info.st_mode)
        self.assertEqual([p.name for p in self.source.parent.iterdir()], ["state.sqlite3"])
        saved = self.target.read_bytes()
        self.report()
        self.assertEqual(self.target.read_bytes(), saved)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)

    def test_atomic_rollback(self):
        self.tick()
        before = self.target.read_bytes()
        self.counters(120, 230)
        with mock.patch.object(history, "record", side_effect=history.HistoryError("synthetic")):
            with self.assertRaises(history.HistoryError):
                self.tick(1060)
        self.assertEqual(self.target.read_bytes(), before)
        self.tick(1060)
        self.assertEqual((self.latest()["upload"], self.latest()["download"]), (20, 30))

    def test_snapshot_blocks_synthetic_writer(self):
        # Separate process is needed: POSIX record locks are process-scoped.
        ctx = multiprocessing.get_context("spawn")
        output = ctx.Queue()
        with history.read_snapshot(self.source):
            child = ctx.Process(target=writer_probe, args=(str(self.source), output))
            child.start()
            child.join(5)
            if child.is_alive():
                child.terminate()
                child.join()
                self.fail("synthetic lock probe timed out")
            self.assertEqual(child.exitcode, 0)
            self.assertEqual(output.get(timeout=1), "blocked")
        output.close()

    def test_reports_bounded_and_errors_redacted(self):
        self.tick()
        self.tick(1060)
        self.assertTrue(self.report(limit=1)["truncated"])
        with self.assertRaises(history.HistoryError) as error:
            history.report(self.target, "sensitive-invalid-input")
        self.assertNotIn("sensitive", str(error.exception))
        with mock.patch.object(history, "system_clock", return_value=history.ObservationClock(1120,1120,"test")), \
                mock.patch.object(history, "sample", side_effect=OSError("sensitive-path")), \
                mock.patch("sys.stderr") as stderr:
            self.assertEqual(history.main(["--source", str(self.source), "--history", str(self.target)]), 1)
            self.assertNotIn("sensitive", str(stderr.write.call_args_list))


if __name__ == "__main__":
    unittest.main()
