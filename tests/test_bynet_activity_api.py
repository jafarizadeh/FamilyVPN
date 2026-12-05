"""Additional offline checks for the administrator-only history projection."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from backend.bynet import activity, cli
from backend.bynet.errors import Error


def report():
    return dict(last_observation={"observed_at": 1060, "available": True,
                                  "private_fixture": "never_return_this"},
                source_available=True, history_incomplete=True, truncated=False,
                intervals=[dict(start=1000, end=1060, upload=7, download=11,
                                evidence="activity_observed", reasons=[],
                                start_observation={"private_fixture": "never_return_this"},
                                end_observation={}),
                           dict(start=1000, end=1000, upload=None, download=None,
                                evidence="unknown", reasons=["baseline"])])


class ProjectionTests(unittest.TestCase):
    def test_strict_projection_and_unknown_interval(self):
        value = activity.project(report())
        self.assertEqual(value["intervals"][0]["upload_bytes"], 7)
        self.assertEqual(value["intervals"][0]["download_bytes"], 11)
        self.assertIsNone(value["intervals"][1]["upload_bytes"])
        self.assertTrue(value["device_observation_available"])
        self.assertNotIn("never_return_this", repr(value))
        self.assertNotIn("start_observation", repr(value))

    def test_unavailable_device_is_distinct_from_source(self):
        r = report()
        r["last_observation"]["available"] = False
        value = activity.project(r)
        self.assertTrue(value["source_available"])
        self.assertFalse(value["device_observation_available"])

    def test_invalid_or_unbounded_rows_rejected(self):
        for changed in (
                {"upload": -1}, {"upload": True}, {"download": 2**64},
                {"evidence": "unknown"}, {"evidence": "no_observed_traffic"},
                {"reasons": ["private_fixture"]}, {"start": float("inf")},
                {"end": 999}, {"reasons": ["baseline", "baseline"]}):
            with self.subTest(changed=changed):
                r = report(); r["intervals"][0].update(changed)
                with self.assertRaises(Error):
                    activity.project(r)
        r = report()
        r["intervals"] *= activity.HISTORY_LIMIT + 1
        with self.assertRaises(Error):
            activity.project(r)

    def test_busy_reader_fails_without_reading_or_waiting(self):
        with tempfile.TemporaryDirectory() as root:
            r = activity.Reader(Path(root)/"history"/"history.sqlite3",
                                state_root=Path(root)/"state")
            with activity._READ_LOCK, mock.patch.object(activity.observer, "report") as read:
                with self.assertRaises(Error) as exc:
                    r.read("a"*32)
                self.assertEqual(exc.exception.status, 503)
                read.assert_not_called()

    def test_history_cli_opt_in_and_public_rejection(self):
        p = cli.parser()
        arguments = ["--state", "/tmp/synthetic-state"]
        a = p.parse_args(arguments + ["serve", "--history-db", "/tmp/synthetic-history/history.sqlite3"])
        self.assertEqual(a.history_db.name, "history.sqlite3")
        with mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                p.parse_args(arguments + ["serve-public", "--history-db", "/tmp/synthetic-history/history.sqlite3"])


if __name__ == "__main__":
    unittest.main()
