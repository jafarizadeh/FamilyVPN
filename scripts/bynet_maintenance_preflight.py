#!/usr/bin/env python3
"""Offline aggregate observation only; never authorizes maintenance."""

import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time


BUSY_MS = 200
QUERY_SECONDS = 1.0
COUNT_KEYS = (
    "open_epochs", "finite_quota_open_epochs", "timed_unactivated_open_epochs",
    "faulted_nonrevoked_profiles", "time_faulted_nonrevoked_profiles",
    "uncertain_nonrevoked_profiles", "affected_nonrevoked_profiles",
    "mismatched_epoch_references", "invalid_state_rows",
)
# Validate table shape without reading credentials or other application values.
SCHEMA = {
    "meta": "key:TEXT value:TEXT",
    "devices": """id:TEXT owner_label:TEXT label:TEXT platform:TEXT core_version:TEXT
        transport_id:TEXT token_hash:TEXT disabled:INTEGER revoked:INTEGER
        used_bytes:INTEGER reserved_bytes:INTEGER quota_bytes:INTEGER
        validity_seconds:INTEGER absolute_expiry:REAL activated_at:REAL
        last_seen_at:REAL created_at:REAL revision:INTEGER runtime_revision:INTEGER
        runtime_config_hash:TEXT lease_until:REAL current_epoch:TEXT fault:INTEGER
        time_fault:INTEGER accounting_uncertain:INTEGER last_stop_reason:TEXT slot:INTEGER""",
    "epochs": """id:TEXT device_id:TEXT up:INTEGER down:INTEGER started_at:REAL
        sampled_at:REAL closed:INTEGER closed_at:REAL stop_reason:TEXT uncertain:INTEGER""",
    "policy_audit": """id:INTEGER device_id:TEXT at:REAL action:TEXT
        measured_before:INTEGER quota_before:INTEGER quota_after:INTEGER
        reserved_before:INTEGER reserved_after:INTEGER""",
}


class Rejected(Exception):
    pass


def report(error=None, counts=None):
    blocked = error is not None or counts is None or any(
        counts[key] for key in ("open_epochs", "mismatched_epoch_references", "invalid_state_rows")
    )
    return {
        "schema_version": 1,
        "status": "BLOCKED" if blocked else "NO_OPEN_EPOCHS_OBSERVED",
        "maintenance_authorized": False,
        "concurrent_admission_may_race": True,
        "error": error,
        "counts": dict.fromkeys(COUNT_KEYS) if counts is None else counts,
        "recent_traffic": {"reliable": False, "profiles": None,
                           "reason": "TRUSTED_RECENCY_UNAVAILABLE"},
    }


def check_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise Rejected("INVALID_INPUT")
    # Even read-only SQLite can create/write WAL shared memory. Do not enter
    # WAL or recovery paths. Never use immutable=1 (it ignores live changes).
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(str(path) + suffix):
            raise Rejected("UNSUPPORTED_JOURNAL")
    return info.st_dev, info.st_ino


def validate_schema(db):
    if db.execute("PRAGMA user_version").fetchone()[0] != 1:
        raise Rejected("UNSUPPORTED_SCHEMA")
    for table, spec in SCHEMA.items():
        if db.execute("SELECT count(*) FROM sqlite_schema WHERE name=? AND type='table'",
                      (table,)).fetchone()[0] != 1:
            raise Rejected("UNSUPPORTED_SCHEMA")
        columns = db.execute(f"PRAGMA table_info({table})").fetchall()
        expected = dict(item.split(":") for item in spec.split())
        if {row[1]: row[2].upper() for row in columns} != expected:
            raise Rejected("UNSUPPORTED_SCHEMA")
        if [row[1] for row in columns if row[5]] != ["key" if table == "meta" else "id"]:
            raise Rejected("UNSUPPORTED_SCHEMA")


def aggregate(db):
    def scalar(sql):
        return db.execute(sql).fetchone()[0]

    counts = dict.fromkeys(COUNT_KEYS, 0)
    counts["open_epochs"] = scalar("SELECT count(*) FROM epochs WHERE closed=0")
    for key, predicate in (
        ("finite_quota_open_epochs", "d.quota_bytes IS NOT NULL"),
        ("timed_unactivated_open_epochs", "d.validity_seconds IS NOT NULL AND d.activated_at IS NULL"),
    ):
        counts[key] = scalar("SELECT count(*) FROM epochs e JOIN devices d ON d.id=e.device_id "
                             "WHERE e.closed=0 AND " + predicate)
    for key, predicate in (
        ("faulted_nonrevoked_profiles", "fault=1"),
        ("time_faulted_nonrevoked_profiles", "time_fault=1"),
        ("uncertain_nonrevoked_profiles", "accounting_uncertain=1"),
        ("affected_nonrevoked_profiles", "(fault=1 OR time_fault=1 OR accounting_uncertain=1)"),
    ):
        counts[key] = scalar("SELECT count(*) FROM devices WHERE revoked=0 AND " + predicate)
    # Count bad references in each direction; a conflict can affect both ends.
    counts["mismatched_epoch_references"] = scalar("""
        SELECT (SELECT count(*) FROM devices d WHERE d.current_epoch IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM epochs e WHERE e.id=d.current_epoch
                          AND e.device_id=d.id AND e.closed=0))
        + (SELECT count(*) FROM epochs e WHERE NOT EXISTS
          (SELECT 1 FROM devices d WHERE d.id=e.device_id
           AND (e.closed=1 OR d.current_epoch=e.id)))
    """)
    counts["invalid_state_rows"] = scalar("""
        SELECT (SELECT count(*) FROM devices WHERE
          typeof(id)!='text' OR length(id)=0
          OR (current_epoch IS NOT NULL AND
              (typeof(current_epoch)!='text' OR length(current_epoch)=0))
          OR typeof(revoked)!='integer' OR revoked NOT IN (0,1)
          OR typeof(fault)!='integer' OR fault NOT IN (0,1)
          OR typeof(time_fault)!='integer' OR time_fault NOT IN (0,1)
          OR typeof(accounting_uncertain)!='integer' OR accounting_uncertain NOT IN (0,1)
          OR (quota_bytes IS NOT NULL AND (typeof(quota_bytes)!='integer' OR quota_bytes<=0))
          OR (validity_seconds IS NOT NULL AND
              (typeof(validity_seconds)!='integer' OR validity_seconds<=0))
          OR (activated_at IS NOT NULL AND typeof(activated_at) NOT IN ('integer','real')))
        + (SELECT count(*) FROM epochs WHERE
          typeof(id)!='text' OR length(id)=0 OR typeof(device_id)!='text' OR length(device_id)=0
          OR typeof(closed)!='integer' OR closed NOT IN (0,1)
          OR (closed=0 AND closed_at IS NOT NULL) OR (closed=1 AND closed_at IS NULL))
    """)
    return counts


def inspect_state(raw_path):
    """Only use on an operator-controlled path; return fixed redacted JSON data."""
    db = None
    try:
        if not isinstance(raw_path, str) or "\x00" in raw_path:
            raise Rejected("INVALID_INPUT")
        path = Path(raw_path)
        if not path.is_absolute() or path.name != "state.sqlite3" or ".." in path.parts:
            raise Rejected("INVALID_INPUT")
        identity = check_file(path)
        # Header bytes are format metadata, never application records.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != identity:
                raise Rejected("READ_UNAVAILABLE")
            header = stream.read(20)
        if header[:16] != b"SQLite format 3\x00":
            raise Rejected("UNSUPPORTED_SCHEMA")
        if header[18:20] != b"\x01\x01":
            raise Rejected("UNSUPPORTED_JOURNAL")
        deadline = time.monotonic() + QUERY_SECONDS
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True,
                             timeout=BUSY_MS / 1000, isolation_level=None)
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        db.execute(f"PRAGMA busy_timeout={BUSY_MS}")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        validate_schema(db)
        counts = aggregate(db)
        if check_file(path) != identity or time.monotonic() >= deadline:
            raise Rejected("READ_UNAVAILABLE")
        return report(counts=counts)
    except Rejected as exc:
        return report(error=exc.args[0])
    except (OSError, ValueError, sqlite3.Error):
        return report(error="READ_UNAVAILABLE")
    finally:
        if db is not None:
            db.close()  # Discard the read transaction; no commit or writes.


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    result = inspect_state(args[0]) if len(args) == 1 else report(error="INVALID_INPUT")
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 2 if result["error"] else 1 if result["status"] == "BLOCKED" else 0


if __name__ == "__main__":
    sys.exit(main())
