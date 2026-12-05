"""Private, bounded, read-only projection of activity-history observations."""
import math
from pathlib import Path
import threading

from scripts import bynet_activity_history as observer
from .errors import Error, require

HISTORY_LIMIT = 120
_READ_LOCK = threading.Lock()
REASONS = frozenset(("baseline", "reboot", "clock_discontinuity", "sample_gap",
                     "source_unavailable", "device_missing", "observation_gap",
                     "epoch_disappeared", "counter_rollback", "accounting_uncertain",
                     "time_uncertain"))


def unavailable():
    return Error("history_unavailable", "Activity history is temporarily unavailable.", 503)


def epoch_time(value):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 1e12


def count(value):
    return type(value) is int and 0 <= value <= observer.MAX_BYTES


def project(report):
    """Allowlist the public-to-admin representation, never emit stored JSON verbatim."""
    sampled = report["last_observation"]["observed_at"]
    available = report["last_observation"]["available"]
    intervals = report["intervals"]
    if (not epoch_time(sampled) or type(available) is not bool or type(intervals) is not list or len(intervals) > HISTORY_LIMIT
            or any(type(report[k]) is not bool for k in ("source_available", "history_incomplete", "truncated"))):
        raise unavailable()
    result = []
    for row in intervals:
        start, end = row["start"], row["end"]
        up, down, evidence, reasons = (row[k] for k in ("upload", "download", "evidence", "reasons"))
        if (not epoch_time(start) or not epoch_time(end) or type(reasons) is not list
                or len(reasons) > len(REASONS) or any(type(r) is not str or r not in REASONS for r in reasons)
                or len(set(reasons)) != len(reasons)):
            raise unavailable()
        if evidence == "unknown":
            valid = up is None and down is None and bool(reasons)
        elif evidence in ("activity_observed", "no_observed_traffic"):
            valid = (count(up) and count(down) and not reasons and start <= end
                     and (bool(up or down) == (evidence == "activity_observed")))
        else:
            valid = False
        if not valid:
            raise unavailable()
        result.append(dict(start_unix=start, end_unix=end, upload_bytes=up,
                           download_bytes=down, evidence=evidence, reasons=reasons))
    return dict(state="sampled", observed_at_unix=sampled,
                source_available=report["source_available"], device_observation_available=available,
                history_incomplete=report["history_incomplete"],
                truncated=report["truncated"], intervals=result)


class Reader:
    def __init__(self, path, *, state_root):
        path = Path(path)
        # Explicit operator path only. Never open the accounting database as history.
        require(path.is_absolute() and ".." not in path.parts
                and path.name == "history.sqlite3" and path.parent != Path(state_root).absolute(),
                "configuration", "Invalid activity history path.")
        self.path = path

    def read(self, identity):
        # POSIX record locks are process-wide; overlapping history reads can
        # otherwise release a lock while another read is still in progress.
        if not _READ_LOCK.acquire(blocking=False):
            raise unavailable()
        try:
            path = observer.private_path(self.path)
            if path.stat().st_size > observer.MAX_HISTORY_DATABASE:
                raise unavailable()
            try:
                raw = observer.report(path, identity, limit=HISTORY_LIMIT)
            except observer.HistoryError as exc:
                if exc.args == ("not_found",):
                    return dict(state="no_observations", observed_at_unix=None,
                                source_available=None, device_observation_available=None, history_incomplete=None,
                                truncated=False, intervals=[])
                raise
            return project(raw)
        except Error:
            raise
        except Exception:
            raise unavailable() from None
        finally:
            _READ_LOCK.release()
