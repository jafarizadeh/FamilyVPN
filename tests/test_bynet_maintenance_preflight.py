"""Synthetic SQLite only: no Store, runtime, network, or operational state."""

import contextlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from scripts import bynet_maintenance_preflight as preflight


DDL = """
PRAGMA user_version=1;
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE devices (
 id TEXT PRIMARY KEY, owner_label TEXT NOT NULL, label TEXT NOT NULL,
 platform TEXT NOT NULL, core_version TEXT NOT NULL,
 transport_id TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE,
 disabled INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0,
 used_bytes INTEGER NOT NULL DEFAULT 0, reserved_bytes INTEGER NOT NULL DEFAULT 0,
 quota_bytes INTEGER, validity_seconds INTEGER, absolute_expiry REAL, activated_at REAL,
 last_seen_at REAL, created_at REAL NOT NULL, revision INTEGER NOT NULL DEFAULT 0,
 runtime_revision INTEGER, runtime_config_hash TEXT, lease_until REAL, current_epoch TEXT,
 fault INTEGER NOT NULL DEFAULT 0, time_fault INTEGER NOT NULL DEFAULT 0,
 accounting_uncertain INTEGER NOT NULL DEFAULT 0, last_stop_reason TEXT, slot INTEGER UNIQUE);
CREATE TABLE epochs (
 id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
 up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
 started_at REAL NOT NULL, sampled_at REAL NOT NULL,
 closed INTEGER NOT NULL DEFAULT 0, closed_at REAL, stop_reason TEXT,
 uncertain INTEGER NOT NULL DEFAULT 0);
CREATE TABLE policy_audit (
 id INTEGER PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
 at REAL NOT NULL, action TEXT NOT NULL, measured_before INTEGER NOT NULL,
 quota_before INTEGER, quota_after INTEGER, reserved_before INTEGER NOT NULL,
 reserved_after INTEGER NOT NULL);
"""
SENTINEL = "SYNTHETIC_SECRET_DO_NOT_OUTPUT"


class MaintenancePreflightTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.path = self.root / "state.sqlite3"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(DDL)
        self.db.execute("INSERT INTO meta VALUES ('admin_hash', ?)", (SENTINEL,))
        self.db.commit()

    def device(self, name="synthetic-profile", **values):
        row = dict(id=name, owner_label=SENTINEL, label=SENTINEL, platform="android",
                   core_version="synthetic", transport_id=SENTINEL + name,
                   token_hash=SENTINEL + name, created_at=100)
        row.update(values)
        self.db.execute("INSERT INTO devices (" + ",".join(row) + ") VALUES ("
                        + ",".join("?" for _ in row) + ")", tuple(row.values()))
        return name

    def epoch(self, device="synthetic-profile", name="synthetic-epoch", **values):
        row = dict(id=name, device_id=device, started_at=100, sampled_at=101)
        row.update(values)
        self.db.execute("INSERT INTO epochs (" + ",".join(row) + ") VALUES ("
                        + ",".join("?" for _ in row) + ")", tuple(row.values()))
        if not values.get("closed"):
            self.db.execute("UPDATE devices SET current_epoch=? WHERE id=?", (name, device))

    def inspect(self):
        self.db.commit()
        result = preflight.inspect_state(str(self.path))
        self.assertEqual(set(result), {"schema_version", "status", "maintenance_authorized",
                                      "concurrent_admission_may_race", "error", "counts", "recent_traffic"})
        self.assertEqual(set(result["counts"]), set(preflight.COUNT_KEYS))
        self.assertFalse(result["maintenance_authorized"])
        self.assertTrue(result["concurrent_admission_may_race"])
        encoded = json.dumps(result)
        for forbidden in (SENTINEL, str(self.root), "synthetic-profile", "synthetic-epoch"):
            self.assertNotIn(forbidden, encoded)
        return result

    def test_empty(self):
        result = self.inspect()
        self.assertEqual(result["status"], "NO_OPEN_EPOCHS_OBSERVED")
        self.assertEqual(set(result["counts"].values()), {0})
        self.assertIsNone(result["error"])

    def test_open_ordinary_finite_and_timed(self):
        for values, finite, timed in (({}, 0, 0), ({"quota_bytes": 100}, 1, 0),
                                      ({"validity_seconds": 60}, 0, 1)):
            with self.subTest(values=values):
                self.db.execute("DELETE FROM epochs")
                self.db.execute("DELETE FROM devices")
                self.device(**values)
                self.epoch()
                result = self.inspect()
                self.assertEqual(result["status"], "BLOCKED")
                self.assertEqual(result["counts"]["open_epochs"], 1)
                self.assertEqual(result["counts"]["finite_quota_open_epochs"], finite)
                self.assertEqual(result["counts"]["timed_unactivated_open_epochs"], timed)
                self.assertEqual(result["counts"]["mismatched_epoch_references"], 0)

    def test_mixed_includes_disabled_revoked_and_excludes_closed(self):
        policies = [{}, {"quota_bytes": 100, "validity_seconds": 60, "disabled": 1},
                    {"validity_seconds": 60, "activated_at": 100},
                    {"quota_bytes": 100, "revoked": 1}]
        for index, values in enumerate(policies):
            name = self.device(str(index), **values)
            self.epoch(name, "epoch" + str(index))
        self.epoch("0", "closed", closed=1, closed_at=102)
        counts = self.inspect()["counts"]
        self.assertEqual(counts["open_epochs"], 4)
        self.assertEqual(counts["finite_quota_open_epochs"], 2)
        self.assertEqual(counts["timed_unactivated_open_epochs"], 1)
        self.assertEqual(counts["invalid_state_rows"], 0)

    def test_fault_counts_are_nonrevoked_union(self):
        self.device("a", fault=1, time_fault=1, accounting_uncertain=1)
        self.device("b", accounting_uncertain=1)
        self.device("c", revoked=1, fault=1, time_fault=1, accounting_uncertain=1)
        result = self.inspect()
        self.assertEqual(result["status"], "NO_OPEN_EPOCHS_OBSERVED")
        counts = result["counts"]
        self.assertEqual(counts["affected_nonrevoked_profiles"], 2)
        self.assertEqual(counts["faulted_nonrevoked_profiles"], 1)
        self.assertEqual(counts["time_faulted_nonrevoked_profiles"], 1)
        self.assertEqual(counts["uncertain_nonrevoked_profiles"], 2)

    def test_reference_inconsistencies(self):
        for case in ("dangling", "orphan", "closed", "wrong_owner", "duplicate", "unreferenced"):
            with self.subTest(case=case):
                self.db.execute("DELETE FROM epochs")
                self.db.execute("DELETE FROM devices")
                self.device()
                if case == "dangling":
                    self.db.execute("UPDATE devices SET current_epoch='missing'")
                elif case == "orphan":
                    self.epoch("missing", closed=1, closed_at=102)
                elif case == "closed":
                    self.epoch(closed=1, closed_at=102)
                    self.db.execute("UPDATE devices SET current_epoch='synthetic-epoch'")
                elif case == "wrong_owner":
                    self.device("second", current_epoch="synthetic-epoch")
                    self.epoch()
                elif case == "duplicate":
                    self.epoch()
                    self.epoch(name="second-epoch")
                else:
                    self.epoch()
                    self.db.execute("UPDATE devices SET current_epoch=NULL")
                result = self.inspect()
                self.assertEqual(result["status"], "BLOCKED")
                self.assertGreater(result["counts"]["mismatched_epoch_references"], 0)

    def test_invalid_flags_cannot_hide_open_epochs(self):
        self.device(fault=2)
        self.epoch(closed=2)
        result = self.inspect()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["counts"]["invalid_state_rows"], 2)

    def test_missing_wrong_schema_and_view(self):
        for sql in ("PRAGMA user_version=2", "DROP TABLE epochs",
                    "ALTER TABLE devices RENAME COLUMN fault TO missing",
                    "DROP TABLE epochs; CREATE VIEW epochs AS SELECT * FROM devices"):
            with self.subTest(sql=sql):
                self.db.close()
                self.path.unlink()
                self.db = sqlite3.connect(self.path)
                self.addCleanup(self.db.close)
                self.db.executescript(DDL + sql)
                result = self.inspect()
                self.assertEqual(result["error"], "UNSUPPORTED_SCHEMA")
                self.assertEqual(set(result["counts"].values()), {None})

    def test_bad_paths_symlink_and_corrupt_file(self):
        link = self.root / "link"
        link.mkdir()
        (link / "state.sqlite3").symlink_to(self.path)
        for raw in (None, "state.sqlite3", "file:///state.sqlite3", "\x00", str(self.root),
                    str(link / "state.sqlite3"), str(self.root / "missing" / "state.sqlite3")):
            with self.subTest(raw=raw):
                result = preflight.inspect_state(raw)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertIsNotNone(result["error"])
                self.assertNotIn(str(self.root), json.dumps(result))
        self.db.close()
        self.path.write_bytes(SENTINEL.encode())
        self.assertEqual(preflight.inspect_state(str(self.path))["error"], "UNSUPPORTED_SCHEMA")

    def test_read_only_no_secret_reads_or_file_changes(self):
        self.device(quota_bytes=100)
        self.epoch()
        self.db.commit()
        before = self.path.read_bytes(), self.path.stat().st_mtime_ns
        original = preflight.aggregate

        def guarded(db):
            self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0], 1)
            self.assertTrue(db.in_transaction)
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("UPDATE devices SET fault=1")
            # mode=ro must still protect the database independently of query_only.
            db.execute("PRAGMA query_only=OFF")
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("UPDATE devices SET fault=1")
            db.execute("PRAGMA query_only=ON")
            forbidden = {"owner_label", "label", "transport_id", "token_hash",
                         "runtime_config_hash", "value", "last_stop_reason", "stop_reason"}
            db.set_authorizer(lambda action, table, column, *_:
                              sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_READ
                              and column in forbidden else sqlite3.SQLITE_OK)
            return original(db)

        self.path.chmod(0o400)
        with mock.patch.object(preflight, "aggregate", side_effect=guarded):
            self.assertIsNone(self.inspect()["error"])
        self.assertEqual(before, (self.path.read_bytes(), self.path.stat().st_mtime_ns))
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_recent_traffic_is_not_inferred_from_sample_or_wall_time(self):
        self.device(last_seen_at=9999999999)
        self.epoch(up=100, down=200)
        recent = self.inspect()["recent_traffic"]
        self.assertFalse(recent["reliable"])
        self.assertIsNone(recent["profiles"])

    def test_read_transaction_keeps_one_snapshot(self):
        original = preflight.aggregate

        def concurrent_write(db):
            with contextlib.closing(sqlite3.connect(self.path, timeout=0.01)) as writer, writer:
                writer.execute("INSERT INTO epochs (id,device_id,started_at,sampled_at) "
                               "VALUES ('later','absent',100,100)")
                with self.assertRaises(sqlite3.OperationalError):
                    writer.commit()
                counts = original(db)
                self.assertEqual(counts["open_epochs"], 0)
                writer.rollback()
            return counts

        with mock.patch.object(preflight, "aggregate", side_effect=concurrent_write):
            self.assertEqual(self.inspect()["status"], "NO_OPEN_EPOCHS_OBSERVED")

    def test_journals_and_wal_are_rejected_without_auxiliary_writes(self):
        sidecar = Path(str(self.path) + "-journal")
        sidecar.symlink_to(self.root / "absent")
        self.assertEqual(self.inspect()["error"], "UNSUPPORTED_JOURNAL")
        sidecar.unlink()
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.close()
        before = self.path.read_bytes()
        result = preflight.inspect_state(str(self.path))
        self.assertEqual(result["error"], "UNSUPPORTED_JOURNAL")
        self.assertEqual(list(self.root.iterdir()), [self.path])
        self.assertEqual(self.path.read_bytes(), before)

    def test_lock_and_progress_timeouts_are_redacted(self):
        self.db.execute("BEGIN EXCLUSIVE")
        self.assertEqual(preflight.inspect_state(str(self.path))["error"], "READ_UNAVAILABLE")
        self.db.rollback()

        def expensive(db):
            db.execute("WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL "
                       "SELECT x+1 FROM n WHERE x<100000000) SELECT sum(x) FROM n").fetchone()

        with mock.patch.object(preflight, "QUERY_SECONDS", 0.02), \
                mock.patch.object(preflight, "aggregate", side_effect=expensive):
            self.assertEqual(self.inspect()["error"], "READ_UNAVAILABLE")

    def test_cli_fixed_json_and_exit_codes(self):
        for args, code in (([], 2), ([SENTINEL, SENTINEL], 2), ([str(self.path)], 0)):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(preflight.main(args), code)
            self.assertIsInstance(json.loads(stdout.getvalue()), dict)
            self.assertNotIn(SENTINEL, stdout.getvalue())
            self.assertEqual(stderr.getvalue(), "")
        self.device()
        self.epoch()
        self.db.commit()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(preflight.main([str(self.path)]), 1)


if __name__ == "__main__":
    unittest.main()
