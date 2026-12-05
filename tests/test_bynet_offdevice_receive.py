"""Synthetic ciphertext byte fixtures only; no actual transfer or key material."""
import datetime as dt
import tempfile
import time
from pathlib import Path
import unittest

from scripts import bynet_backup as backup
from scripts import bynet_offdevice_receive as receive


class TransferTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.incoming = self.root / "incoming"
        self.dest = self.root / "generations"
        for p in (self.incoming, self.dest):
            p.mkdir(mode=0o700)
        self.now = dt.datetime(2026, 12, 4, tzinfo=dt.timezone.utc)

    def fixture(self, index):
        stamp = self.now - dt.timedelta(days=20-index)
        name = stamp.strftime("%Y%m%dT%H%M%S%fZ-") + f"{index:032x}"
        p = self.incoming / name
        p.mkdir(mode=0o700)
        inner = p / name
        inner.mkdir(mode=0o700)
        for file in receive.NAMES:
            q = inner / file
            q.write_bytes(f"synthetic ciphertext {index} {file}".encode())
            q.chmod(0o600)
        receipt = receive.receipt_for(inner, deadline=time.monotonic()+10)
        receive.write_receipt(p / receive.RECEIPT, receipt)
        return p

    def publish(self, bundle):
        return receive.publish(bundle, self.dest, now=self.now)

    def stored(self):
        return sorted(p.name for p in self.dest.iterdir() if not p.name.startswith("."))

    def test_seven_newest_and_duplicate(self):
        bundles = [self.fixture(i) for i in range(10)]
        for bundle in bundles:
            self.assertTrue(self.publish(bundle)["published"])
        self.assertEqual(self.stored(), [p.name for p in bundles[-7:]])
        self.assertFalse(self.publish(bundles[-1])["published"])
        with self.assertRaises(backup.BackupError):
            self.publish(bundles[0])
        self.assertEqual(len(self.stored()), 7)

    def test_tamper_and_failed_transfer_preserve_all(self):
        old = self.fixture(1)
        self.publish(old)
        new = self.fixture(2)
        (new / new.name / receive.NAMES[0]).write_bytes(b"changed")
        with self.assertRaises(backup.BackupError):
            self.publish(new)
        self.assertEqual(self.stored(), [old.name])

    def test_corrupt_previous_blocks_pruning(self):
        old = self.fixture(1)
        self.publish(old)
        (self.dest / old.name / old.name / receive.NAMES[0]).write_bytes(b"changed")
        with self.assertRaises(backup.BackupError):
            self.publish(self.fixture(2))
        self.assertEqual(self.stored(), [old.name])

    def test_symlink_rejected(self):
        p = self.fixture(1)
        file = p / p.name / receive.NAMES[0]
        saved = self.root / "other"
        file.rename(saved)
        file.symlink_to(saved)
        with self.assertRaises(OSError):
            self.publish(p)
        self.assertEqual(self.stored(), [])

    def test_unknown_destination_content_preserved(self):
        unexpected = self.dest / "unknown"
        unexpected.mkdir()
        with self.assertRaises((backup.BackupError, ValueError)):
            self.publish(self.fixture(1))
        self.assertTrue(unexpected.exists())
