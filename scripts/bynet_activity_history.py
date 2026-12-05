#!/usr/bin/env python3
"""Optional offline history observer. Never imports the writable runtime Store."""
import argparse
import contextlib
import errno
from dataclasses import dataclass
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time

MAX_DEVICES = 1000
MAX_EPOCHS = 10000
MAX_DATABASE = 64 * 1024 * 1024
MAX_HISTORY_DATABASE = 256 * 1024 * 1024
MAX_BYTES = 2**63 - 1
GAP_SECONDS = 150
# Retry only proven POSIX lock contention, never unsafe paths or invalid data.
SOURCE_RETRY_DELAYS = (0.05, 0.12, 0.23, 0.40)
RETENTION_DAYS = 30
ID = re.compile(r"[0-9a-f]{32}\Z")
FIELDS = ("id", "last_seen_at", "activated_at", "disabled", "revoked", "fault",
          "time_fault", "accounting_uncertain", "lease_until", "revision", "runtime_revision")
FLAGS = ("disabled", "revoked", "fault", "time_fault", "accounting_uncertain")


class HistoryError(Exception):
    """Messages are fixed codes, never paths, identifiers or SQLite diagnostics."""


class SourceBusy(HistoryError):
    """The nonblocking source read lock collided with another process."""


def require(condition, code="invalid_data"):
    if not condition:
        raise HistoryError(code)


def private_path(value, *, new=False):
    require(".." not in Path(value).parts, "unsafe_path")
    path = Path(os.path.abspath(value))
    root_uid = Path(path.anchor).stat().st_uid
    # No symlink components, including dangling links; no writable ancestors
    # except a root-owned sticky temporary directory used by local tests.
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode), "unsafe_path")
        writable = info.st_mode & 0o022
        sticky_root = info.st_uid == root_uid and info.st_mode & stat.S_ISVTX
        require(not writable or sticky_root, "unsafe_path")
    parent = path.parent.stat()
    require(parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700,
            "unsafe_path")
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = Path(str(path) + suffix)
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            require(suffix != "" or new, "unavailable")
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                "unsafe_path")
    return path


@contextlib.contextmanager
def read_snapshot(value, *, source=True):
    """Immutable SQLite reads under a real POSIX rollback-journal read lock.

    Lock pending/reserved/shared bytes before inspecting the header and sidecars.
    This rejects existing writers and blocks new writers during bounded SELECTs.
    Immutable mode alone is unsafe for a changing database; the external lock is
    essential. It also guarantees SQLite never creates source WAL/SHM/journals.
    The lock is held until the read-only SQLite connection has closed.
    """
    path = private_path(value)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    db = None
    try:
        try:
            fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB, 514, 0x40000000)
        except OSError as exc:
            if source and exc.errno in (errno.EACCES, errno.EAGAIN):
                raise SourceBusy("source_busy") from None
            raise
        info = os.fstat(fd)
        named = path.stat()
        require((info.st_dev, info.st_ino) == (named.st_dev, named.st_ino), "unsafe_path")
        require(100 <= info.st_size and (not source or info.st_size <= MAX_DATABASE), "database_bound")
        for suffix in ("-journal", "-wal", "-shm"):
            require(not os.path.lexists(str(path) + suffix), "source_busy_or_wal")
        header = os.pread(fd, 100, 0)
        require(header[:16] == b"SQLite format 3\x00" and header[18:20] == b"\x01\x01",
                "unsupported_database")
        db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=1)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        steps = [0]
        deadline = time.monotonic() + 1

        def budget():
            steps[0] += 1
            return steps[0] > 2000 or time.monotonic() > deadline

        db.set_progress_handler(budget, 1000)
        yield db
    finally:
        if db is not None:
            db.close()
        os.close(fd)


def integer(value, *, nullable=False):
    return (nullable and value is None) or type(value) is int and 0 <= value <= MAX_BYTES


def timestamp(value):
    return value is None or type(value) in (float, int) and math.isfinite(value) and 0 <= value <= 1e12


def read_source(path):
    with read_snapshot(path) as db:
        require(db.execute("PRAGMA user_version").fetchone()[0] == 1, "schema")
        for name, columns in (("devices", FIELDS),
                              ("epochs", ("id", "device_id", "up", "down", "closed", "uncertain"))):
            obj = db.execute("SELECT type FROM sqlite_master WHERE name=?", (name,)).fetchall()
            require(len(obj) == 1 and obj[0][0] == "table", "schema")
            declared = {r[1]: r for r in db.execute(f"PRAGMA table_xinfo({name})")}
            require(all(c in declared and declared[c][6] == 0 for c in columns), "schema")
        rows = db.execute("SELECT " + ",".join(FIELDS) + " FROM devices LIMIT ?",
                          (MAX_DEVICES + 1,)).fetchall()
        require(len(rows) <= MAX_DEVICES, "device_bound")
        result = {}
        for row in rows:
            d = dict(row)
            identity = d.pop("id")
            require(isinstance(identity, str) and ID.fullmatch(identity) and identity not in result)
            require(all(type(d[f]) is int and d[f] in (0, 1) for f in FLAGS))
            require(all(timestamp(d[f]) for f in ("last_seen_at", "activated_at", "lease_until")))
            require(integer(d["revision"]) and integer(d["runtime_revision"], nullable=True))
            result[identity] = {"observation": d, "epochs": {}, "up": 0, "down": 0}
        rows = db.execute("SELECT id,device_id,up,down,closed,uncertain FROM epochs LIMIT ?",
                          (MAX_EPOCHS + 1,)).fetchall()
        require(len(rows) <= MAX_EPOCHS, "epoch_bound")
        seen = set()
        for epoch, identity, up, down, closed, uncertain in rows:
            require(isinstance(epoch, str) and ID.fullmatch(epoch) and epoch not in seen)
            seen.add(epoch)
            require(identity in result and integer(up) and integer(down))
            require(type(closed) is int and closed in (0, 1)
                    and type(uncertain) is int and uncertain in (0, 1))
            d = result[identity]
            # Epoch keys are only continuity fingerprints, never report fields.
            key = hashlib.sha256(epoch.encode("ascii")).hexdigest()
            d["epochs"][key] = [up, down, closed, uncertain]
            d["up"] += up
            d["down"] += down
            require(max(d["up"], d["down"]) <= MAX_BYTES, "counter_bound")
        return result


def read_source_with_retry(path):
    """Retry a brief writer collision without retaining a source file lock.

    At most five nonblocking attempts; total scheduled sleeps 0.8 seconds.
    Other exceptions, including unsafe paths, WAL and corrupt data, propagate.
    If contention persists the normal unknown-observation path is preserved.
    """
    for delay in SOURCE_RETRY_DELAYS:
        try:
            return read_source(path)
        except SourceBusy:
            time.sleep(delay)
    return read_source(path)


@dataclass(frozen=True)
class ObservationClock:
    wall: float
    monotonic: float
    boot: str

    def validate(self):
        require(timestamp(self.wall) and self.wall is not None
                and timestamp(self.monotonic) and self.monotonic is not None
                and isinstance(self.boot, str) and 1 <= len(self.boot) <= 128, "clock")


SCHEMA = """
PRAGMA user_version=1;
CREATE TABLE checkpoint (singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload TEXT NOT NULL);
CREATE TABLE baselines (device_id TEXT PRIMARY KEY, payload TEXT NOT NULL);
CREATE TABLE intervals (
    sequence INTEGER PRIMARY KEY, device_id TEXT NOT NULL, start REAL NOT NULL, end REAL NOT NULL,
    upload INTEGER, download INTEGER, evidence TEXT NOT NULL, reasons TEXT NOT NULL,
    start_observation TEXT NOT NULL, end_observation TEXT NOT NULL);
CREATE INDEX interval_device ON intervals(device_id, sequence);
CREATE INDEX interval_retention ON intervals(end);
"""


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def open_history(path):
    path = private_path(path, new=True)
    created = False
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
        created = True
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=1, isolation_level=None)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        require(db.execute("PRAGMA journal_mode").fetchone()[0] == "delete", "history_schema")
        db.execute("PRAGMA synchronous=FULL")
        # Stop rather than consume unbounded disk if retention/coalescing
        # cannot keep up. SQLite refuses further growth at the page limit.
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        max_pages = MAX_HISTORY_DATABASE // page_size
        require(db.execute("PRAGMA page_count").fetchone()[0] <= max_pages, "history_bound")
        require(db.execute(f"PRAGMA max_page_count={max_pages}").fetchone()[0] <= max_pages,
                "history_bound")
        if created:
            db.executescript("BEGIN IMMEDIATE;" + SCHEMA + "COMMIT;")
        require(db.execute("PRAGMA user_version").fetchone()[0] == 1, "history_schema")
        db.row_factory = sqlite3.Row
        return db
    except BaseException:
        db.close()
        raise


def observation(sample, clock):
    if sample is None:
        return {"observed_at": clock.wall, "enforcement": "unknown", "available": False}
    d = dict(sample["observation"], observed_at=clock.wall, available=True)
    if d["time_fault"] or (d["lease_until"] or 0) > clock.wall + 60:
        d["enforcement"] = "unknown"
    elif d["fault"] or (d["lease_until"] or 0) <= clock.wall:
        d["enforcement"] = "unavailable"
    else:
        d["enforcement"] = "available" if d["revision"] == d["runtime_revision"] else "pending"
    return d


def record(db, identity, previous, current, up, down, reasons):
    start = previous["observation"] if previous else current
    evidence = "unknown" if up is None else "activity_observed" if up or down else "no_observed_traffic"
    # Only ordinary idle windows coalesce, up to one hour. Preserve both endpoint
    # observations, and never merge across an activity or uncertainty boundary.
    last = db.execute("SELECT * FROM intervals WHERE device_id=? ORDER BY sequence DESC LIMIT 1",
                      (identity,)).fetchone()
    def signature(d):
        return {k: v for k, v in d.items() if k not in ("observed_at", "lease_until")}
    if (evidence == "no_observed_traffic" and not reasons and last is not None
            and last["evidence"] == evidence and last["reasons"] == "[]"
            and last["end"] == start["observed_at"]
            and 0 <= current["observed_at"] - last["start"] <= 3600
            and signature(json.loads(last["end_observation"])) == signature(current)
            and signature(start) == signature(current)):
        db.execute("UPDATE intervals SET end=?,end_observation=? WHERE sequence=?",
                   (current["observed_at"], packed(current), last["sequence"]))
    else:
        db.execute("INSERT INTO intervals(device_id,start,end,upload,download,evidence,reasons,"
                   "start_observation,end_observation) VALUES (?,?,?,?,?,?,?,?,?)",
                   (identity, start["observed_at"], current["observed_at"], up, down,
                    evidence, packed(sorted(set(reasons))), packed(start), packed(current)))


def sample(source, history, clock, *, retention_days=RETENTION_DAYS):
    """One atomic checkpoint; explicit clocks make offline tests deterministic."""
    clock.validate()
    require(type(retention_days) is int and 1 <= retention_days <= 365, "retention")
    source_path = Path(os.path.abspath(source))
    history_path = Path(os.path.abspath(history))
    require(".." not in Path(source).parts and ".." not in Path(history).parts, "unsafe_path")
    require(source_path != history_path and source_path.parent != history_path.parent, "separate_state")
    db = open_history(history_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT payload FROM checkpoint WHERE singleton=1").fetchone()
        previous_clock = json.loads(row[0]) if row else None
        clock_data = {"wall": clock.wall, "monotonic": clock.monotonic, "boot": clock.boot}
        if previous_clock and all(previous_clock[k] == v for k, v in clock_data.items()):
            db.rollback()
            return "unchanged"
        gap = []
        if previous_clock:
            elapsed = clock.monotonic - previous_clock["monotonic"]
            wall_elapsed = clock.wall - previous_clock["wall"]
            if clock.boot != previous_clock["boot"]:
                gap.append("reboot")
            elif elapsed <= 0 or wall_elapsed < 0 or abs(wall_elapsed - elapsed) > 5:
                gap.append("clock_discontinuity")
            elif elapsed > GAP_SECONDS:
                gap.append("sample_gap")
        saved = {r[0]: json.loads(r[1]) for r in db.execute("SELECT device_id,payload FROM baselines LIMIT ?",
                                                         (MAX_DEVICES + 1,))}
        require(len(saved) <= MAX_DEVICES, "device_bound")
        failure = False
        try:
            snapshots = read_source_with_retry(source_path)
            require(len(set(saved) | set(snapshots)) <= MAX_DEVICES, "device_bound")
            retained = dict(saved, **snapshots)
            require(sum(len(d["epochs"]) for d in retained.values()) <= MAX_EPOCHS, "epoch_bound")
        except (HistoryError, OSError, sqlite3.Error, ValueError):
            snapshots, failure = {}, True
        for identity in sorted(set(saved) | set(snapshots)):
            old, new = saved.get(identity), snapshots.get(identity)
            current = observation(new, clock)
            reasons = list(gap)
            up = down = None
            if new is None:
                reasons.append("source_unavailable" if failure else "device_missing")
            else:
                if old is None:
                    reasons.append("baseline")
                elif not old["observation"]["available"]:
                    reasons.append("observation_gap")
                else:
                    old_epochs = old["epochs"]
                    if not old_epochs.keys() <= new["epochs"].keys():
                        reasons.append("epoch_disappeared")
                    for key in old_epochs.keys() & new["epochs"].keys():
                        a, b = old_epochs[key], new["epochs"][key]
                        if b[0] < a[0] or b[1] < a[1] or b[2] < a[2] or b[3] < a[3]:
                            reasons.append("counter_rollback")
                prior = old["observation"] if old else {}
                if (current["accounting_uncertain"] or prior.get("accounting_uncertain")
                        or any(e[3] for e in new["epochs"].values())):
                    reasons.append("accounting_uncertain")
                if current["time_fault"] or prior.get("time_fault") or current["enforcement"] == "unknown":
                    reasons.append("time_uncertain")
                if old and not reasons:
                    up, down = new["up"] - old["up"], new["down"] - old["down"]
                    require(min(up, down) >= 0, "counter_rollback")
            if gap:
                current["enforcement"] = "unknown"
            record(db, identity, old, current, up, down, reasons)
            baseline = dict(new or old)
            baseline["observation"] = current
            baseline["history_incomplete"] = bool(reasons or (old and old["history_incomplete"]))
            db.execute("INSERT INTO baselines VALUES (?,?) ON CONFLICT(device_id) DO UPDATE SET payload=excluded.payload",
                       (identity, packed(baseline)))
        # Do not expire evidence using a discontinuous wall clock. Ordinary
        # retention resumes after a comparable pair of clock observations.
        if not gap:
            db.execute("DELETE FROM intervals WHERE end < ?", (clock.wall - retention_days * 86400,))
        clock_data["source_available"] = not failure
        db.execute("INSERT INTO checkpoint VALUES (1,?) ON CONFLICT(singleton) DO UPDATE SET payload=excluded.payload",
                   (packed(clock_data),))
        db.commit()
        return "source_unavailable" if failure else "recorded"
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def report(history, device_id, *, limit=100):
    """Private local read-only API. Returned objects deliberately omit IDs."""
    require(isinstance(device_id, str) and ID.fullmatch(device_id), "invalid_device")
    require(type(limit) is int and 1 <= limit <= 1000, "report_bound")
    with read_snapshot(history, source=False) as db:
        require(db.execute("PRAGMA user_version").fetchone()[0] == 1, "history_schema")
        row = db.execute("SELECT payload FROM baselines WHERE device_id=?", (device_id,)).fetchone()
        require(row is not None, "not_found")
        baseline = json.loads(row[0])
        rows = db.execute("SELECT start,end,upload,download,evidence,reasons,start_observation,end_observation "
                          "FROM intervals WHERE device_id=? ORDER BY sequence DESC LIMIT ?",
                          (device_id, limit + 1)).fetchall()
        intervals = []
        for r in rows[:limit]:
            item = dict(r)
            for key in ("reasons", "start_observation", "end_observation"):
                item[key] = json.loads(item[key])
            intervals.append(item)
        checkpoint = json.loads(db.execute("SELECT payload FROM checkpoint WHERE singleton=1").fetchone()[0])
        return {"last_observation": baseline["observation"],
                "last_lifetime_epoch_sums": {"upload": baseline["up"], "download": baseline["down"]},
                "history_incomplete": baseline["history_incomplete"],
                "source_available": checkpoint["source_available"],
                "intervals": intervals, "truncated": len(rows) > limit}


def system_clock():
    # Only used by an explicitly invoked observer, never by fixture tests.
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    require(re.fullmatch(r"[0-9a-f-]{36}", boot) is not None, "clock")
    return ObservationClock(time.time(), time.clock_gettime(time.CLOCK_BOOTTIME), boot)


def main(argv=None):
    class PrivateParser(argparse.ArgumentParser):
        def error(self, message):
            self.exit(2, "activity_history: invalid arguments\n")

    parser = PrivateParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--history", required=True)
    args = parser.parse_args(argv)
    try:
        status = sample(args.source, args.history, system_clock())
    except (HistoryError, OSError, sqlite3.Error, ValueError):
        print("activity_history: unavailable", file=sys.stderr)
        return 1
    print("activity_history: " + status)
    return int(status == "source_unavailable")


if __name__ == "__main__":
    raise SystemExit(main())
