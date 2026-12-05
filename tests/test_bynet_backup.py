"""Only synthetic SQLite files; never invoke production CLI or live services."""
import contextlib
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest import mock
from scripts import bynet_backup as backup


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dest = self.root / 'backups'
        self.dest.mkdir(mode=0o700)
        self.sources = tuple(self.root / name for name in backup.NAMES)
        for source in self.sources:
            with contextlib.closing(sqlite3.connect(source)) as db, db:
                db.execute('CREATE TABLE quota (used INTEGER)')
                db.execute('INSERT INTO quota VALUES (123)')
        self.now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)

    def run_backup(self, **kwargs):
        return backup.run_backup(sources=self.sources, destination=self.dest,
                                 clock=lambda: self.now, **kwargs)

    def test_backup_manifest_restore_and_unique_names(self):
        first = self.run_backup()
        second = self.run_backup()
        self.assertNotEqual(first, second)
        manifest = backup.verify_generation(first, time.monotonic() + 10)
        self.assertEqual(set(manifest['files']), set(backup.NAMES))
        self.assertNotIn(str(self.root), json.dumps(manifest))
        scratch = self.root / 'restore'
        backup.verify_restore(first, scratch)
        with contextlib.closing(sqlite3.connect(scratch / 'state.sqlite3')) as db, db:
            self.assertEqual(db.execute('SELECT used FROM quota').fetchone(), (123,))
        with self.assertRaises(FileExistsError):
            backup.verify_restore(first, scratch)

    def test_retention_and_failed_source_preserves_good(self):
        generations = []
        for day in range(9):
            self.now += dt.timedelta(days=1)
            generations.append(self.run_backup())
        self.assertFalse(generations[0].exists())
        self.assertEqual(len(list(self.dest.glob('*Z-*'))), 7)
        self.sources[1].write_bytes(b'broken')
        with self.assertRaises(Exception):
            self.run_backup()
        self.assertTrue(all(path.exists() for path in generations[-7:]))

    def test_symlinks_and_unknown_entries_are_preserved(self):
        other = self.root / 'outside'
        other.mkdir()
        unknown = self.dest / 'unexpected'
        unknown.symlink_to(other, target_is_directory=True)
        with self.assertRaises(backup.BackupError):
            self.run_backup()
        self.assertTrue(unknown.is_symlink())
        unknown.unlink()
        self.sources[0].unlink()
        self.sources[0].symlink_to(self.sources[1])
        with self.assertRaises(OSError):
            self.run_backup()

    def test_lock_and_deadline(self):
        fd = os.open(self.dest / '.lock', os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_backup()
        finally:
            os.close(fd)
        with self.assertRaises(backup.BackupError):
            self.run_backup(seconds=-1)

    def test_wal_and_oversize_rejected(self):
        with contextlib.closing(sqlite3.connect(self.sources[0])) as db, db:
            db.execute('PRAGMA journal_mode=WAL')
            with self.assertRaises(backup.BackupError):
                self.run_backup()
        # Independent destination isolates the size-bound case.
        self.dest = self.root / 'more-backups'
        self.dest.mkdir(mode=0o700)
        with mock.patch.object(backup, 'MAX_BYTES', 1):
            with self.assertRaises(backup.BackupError):
                self.run_backup()

    def test_interrupted_stage_and_retirement_recover_without_touching_good(self):
        old = self.run_backup()
        staged = self.dest / ('.stage-' + 'a' * 32)
        staged.mkdir(mode=0o700)
        partial = staged / 'state.sqlite3-journal'
        partial.write_bytes(b'partial')
        partial.chmod(0o600)
        retired = self.dest / ('.prune-' + old.name)
        retired.mkdir(mode=0o700)
        (retired / 'manifest.json').touch(mode=0o600)
        new = self.run_backup()
        self.assertTrue(old.exists() and new.exists())
        self.assertFalse(staged.exists() or retired.exists())

    def test_failed_stage_can_retry_but_unknown_contents_preserved(self):
        first = self.run_backup()
        saved = self.sources[1].read_bytes()
        self.sources[1].write_bytes(b'broken')
        with self.assertRaises(Exception):
            self.run_backup()
        self.sources[1].write_bytes(saved)
        self.assertTrue(first.exists() and self.run_backup().exists())
        stage = self.dest / ('.stage-' + 'b' * 32)
        stage.mkdir(mode=0o700)
        (stage / 'unknown').touch(mode=0o600)
        with self.assertRaises(backup.BackupError):
            self.run_backup()
        self.assertTrue((stage / 'unknown').exists())

    def test_tampering_blocks_pruning(self):
        generation = self.run_backup()
        (generation / 'state.sqlite3').write_bytes(b'corrupt')
        with self.assertRaises(backup.BackupError):
            self.run_backup()
        self.assertTrue(generation.exists())

    def test_atomic_publication_failure_keeps_previous(self):
        previous = self.run_backup()
        with mock.patch.object(backup.os, 'rename', side_effect=OSError('synthetic')):
            with self.assertRaises(OSError):
                self.run_backup()
        backup.verify_generation(previous, time.monotonic() + 10)
        self.assertEqual(len(list(self.dest.glob('*Z-*'))), 1)
        self.assertEqual(len(list(self.dest.glob('.stage-*'))), 0)
        self.assertTrue(self.run_backup().exists())

    def test_read_only_source_and_busy_source(self):
        before = [p.read_bytes() for p in self.sources]
        self.run_backup()
        self.assertEqual(before, [p.read_bytes() for p in self.sources])
        with backup.reader(self.sources[0], time.monotonic() + 10) as (db, _):
            with self.assertRaises(sqlite3.OperationalError):
                db.execute('UPDATE quota SET used=0')
        with contextlib.closing(sqlite3.connect(self.sources[0], timeout=0)) as writer, writer:
            writer.execute('BEGIN EXCLUSIVE')
            with self.assertRaises(sqlite3.OperationalError):
                self.run_backup(seconds=1)

    def test_extra_generation_file_and_sidecar_symlink(self):
        previous = self.run_backup()
        extra = previous / 'unexpected'
        extra.write_text('synthetic')
        with self.assertRaises(backup.BackupError):
            self.run_backup()
        self.assertTrue(extra.exists())
        extra.unlink()
        sidecar = Path(str(self.sources[0]) + '-journal')
        sidecar.symlink_to(self.sources[1])
        with self.assertRaises(OSError):
            self.run_backup()
        self.assertTrue(previous.exists())

    def test_permissions_and_ancestor_symlink(self):
        self.dest.chmod(0o755)
        with self.assertRaises(backup.BackupError):
            self.run_backup()
        self.dest.chmod(0o700)
        alias = self.root / 'alias'
        alias.symlink_to(self.dest, target_is_directory=True)
        self.dest = alias
        with self.assertRaises(OSError):
            self.run_backup()


if __name__ == '__main__':
    unittest.main()
