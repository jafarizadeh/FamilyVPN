"""Actual GPG roundtrip with throwaway keys and synthetic SQLite data only."""
import contextlib
import fcntl
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from scripts import bynet_backup as backup
from scripts import bynet_backup_envelope as envelope


@unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgconf"), "GnuPG unavailable")
class EncryptedBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-envelope-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("source", "generation", "sender", "receiver", "wrong", "cipher", "restore"):
            (self.root / name).mkdir(mode=0o700)
        self.sender = self.root / "sender"
        self.receiver = self.root / "receiver"
        self.wrong = self.root / "wrong"
        for home in (self.sender, self.receiver, self.wrong):
            self.addCleanup(self.stop_agent, home)
        paths = tuple(self.root / "source" / name for name in backup.NAMES)
        for path in paths:
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE synthetic_usage (used INTEGER)")
                db.execute("INSERT INTO synthetic_usage VALUES (123)")
            path.chmod(0o600)
        self.generation = backup.run_backup(sources=paths, destination=self.root / "generation")
        self.gpg(self.receiver, "--pinentry-mode", "loopback", "--passphrase", "",
                 "--quick-generate-key", "Synthetic Backup Test <synthetic@example.invalid>",
                 "ed25519", "cert", "1d")
        primary = self.fingerprints(self.receiver)[0]
        self.gpg(self.receiver, "--pinentry-mode", "loopback", "--passphrase", "",
                 "--quick-add-key", primary, "cv25519", "encr", "1d")
        self.subkey = self.fingerprints(self.receiver)[-1]
        self.assertNotEqual(primary, self.subkey)
        exported = self.gpg(self.receiver, "--export", primary).stdout
        self.gpg(self.sender, "--import", data=exported)
        secret_listing = self.gpg(self.sender, "--with-colons", "--list-secret-keys").stdout
        self.assertFalse(any(line.startswith(b"sec:") for line in secret_listing.splitlines()))

    def stop_agent(self, home):
        subprocess.run(["/usr/bin/gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)

    def gpg(self, home, *args, data=None, success=True):
        result = subprocess.run(["/usr/bin/gpg", "--no-options", "--homedir", str(home),
                                 "--batch", "--no-tty", *args], input=data, capture_output=True,
                                timeout=15, check=False)
        self.assertEqual(result.returncode == 0, success, "synthetic GPG operation failed")
        return result

    def fingerprints(self, home):
        result = self.gpg(home, "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint",
                          "--list-keys")
        return [line.split(":")[9] for line in result.stdout.decode().splitlines()
                if line.startswith("fpr:")]

    def export(self, recipient=None):
        return envelope.export_generation(self.generation, self.root / "cipher", self.sender,
                                          self.subkey if recipient is None else recipient)

    def test_roundtrip_tamper_and_wrong_key(self):
        encrypted = self.export()
        self.assertEqual(set(p.name for p in encrypted.iterdir()),
                         {n + ".gpg" for n in envelope.FILES})
        restored = self.root / "restore" / self.generation.name
        restored.mkdir(mode=0o700)
        for name in envelope.FILES:
            source = encrypted / (name + ".gpg")
            self.assertEqual(source.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(b"SQLite format 3", source.read_bytes())
            path = restored / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                result = subprocess.run(["/usr/bin/gpg", "--no-options", "--homedir",
                                         str(self.receiver), "--batch", "--no-tty",
                                         "--decrypt", str(source)], stdout=fd,
                                        stderr=subprocess.DEVNULL, timeout=15)
                self.assertEqual(result.returncode, 0)
            finally:
                os.close(fd)
        self.assertEqual(backup.verify_generation(restored, time.monotonic()+10),
                         backup.verify_generation(self.generation, time.monotonic()+10))
        scratch = self.root / "restore" / "scratch"
        backup.verify_restore(restored, scratch)
        with contextlib.closing(sqlite3.connect(scratch / "state.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT used FROM synthetic_usage").fetchone(), (123,))
        sample = encrypted / "state.sqlite3.gpg"
        self.gpg(self.wrong, "--decrypt", str(sample), success=False)
        tampered = bytearray(sample.read_bytes())
        tampered[len(tampered)//2] ^= 0x80
        bad = self.root / "tampered.gpg"
        bad.write_bytes(tampered)
        self.gpg(self.receiver, "--decrypt", str(bad), success=False)
        with self.assertRaises(backup.BackupError):
            self.export()  # Never overwrite a published generation.

    def verify(self, encrypted, *, keyring=None, recipient=None):
        return envelope.verify_encrypted_generation(encrypted, self.root / "restore",
                                                    keyring or self.receiver,
                                                    recipient or self.subkey)

    def test_recovery_verifier_roundtrip_and_private_cleanup(self):
        encrypted = self.export()
        report = self.verify(encrypted)
        self.assertTrue(report["verified"])
        self.assertEqual(report["files"], 2)
        self.assertGreater(report["bytes"], 0)
        self.assertEqual(list((self.root / "restore").iterdir()), [])

    def test_recovery_verifier_wrong_key_or_fingerprint_fails_closed(self):
        encrypted = self.export()
        for kw in (dict(keyring=self.wrong), dict(recipient="A"*40)):
            with self.subTest(kw=tuple(kw)), self.assertRaises(backup.BackupError):
                self.verify(encrypted, **kw)
            self.assertEqual(list((self.root / "restore").iterdir()), [])

    def test_recovery_verifier_rejects_tampering_and_missing_files(self):
        encrypted = self.export()
        target = encrypted / "state.sqlite3.gpg"
        original = target.read_bytes()
        data = bytearray(original)
        data[len(data)//2] ^= 0x80
        target.write_bytes(data)
        with self.assertRaises(backup.BackupError):
            self.verify(encrypted)
        target.write_bytes(original)
        target.unlink()
        with self.assertRaises(backup.BackupError):
            self.verify(encrypted)
        self.assertEqual(list((self.root / "restore").iterdir()), [])

    def test_recovery_verifier_rejects_symlink_and_extra_file(self):
        encrypted = self.export()
        target = encrypted / "history.sqlite3.gpg"
        saved = self.root / "saved.gpg"
        target.rename(saved)
        target.symlink_to(saved)
        with self.assertRaises(OSError):
            self.verify(encrypted)
        target.unlink()
        saved.rename(target)
        (encrypted / "unexpected").touch(mode=0o600)
        with self.assertRaises(backup.BackupError):
            self.verify(encrypted)
        self.assertEqual(list((self.root / "restore").iterdir()), [])

    def test_recovery_verifier_rejects_mixed_generations(self):
        first = self.export()
        paths = tuple(self.root / "source" / name for name in backup.NAMES)
        with contextlib.closing(sqlite3.connect(paths[1])) as db, db:
            db.execute("UPDATE synthetic_usage SET used=456")
        second_gen = backup.run_backup(sources=paths, destination=self.root / "generation")
        second = envelope.export_generation(second_gen, self.root / "cipher", self.sender, self.subkey)
        (first / "history.sqlite3.gpg").write_bytes((second / "history.sqlite3.gpg").read_bytes())
        with self.assertRaises(backup.BackupError):
            self.verify(first)
        self.assertEqual(list((self.root / "restore").iterdir()), [])

    def test_recovery_verifier_bounds_manifest_plaintext(self):
        encrypted = self.export()
        target = encrypted / "manifest.json.gpg"
        target.unlink()
        source = self.root / "oversize-manifest"
        source.write_bytes(b"x" * 4097)
        source.chmod(0o600)
        envelope.encrypt_one(source, target, self.sender, self.subkey, time.monotonic()+10)
        with self.assertRaises(backup.BackupError):
            self.verify(encrypted)
        self.assertEqual(list((self.root / "restore").iterdir()), [])

    def test_unknown_recipient_cannot_publish(self):
        with self.assertRaises(backup.BackupError):
            self.export("A"*40)
        self.assertFalse((self.root / "cipher" / self.generation.name).exists())
        self.assertFalse(list((self.root / "cipher").glob(".encrypted-stage-*")))

    def test_export_refuses_concurrent_backup_lock(self):
        fd = os.open(self.generation.parent / ".lock", os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.export()
        finally:
            os.close(fd)
        self.assertFalse((self.root / "cipher" / self.generation.name).exists())

    def test_partial_encryption_never_publishes(self):
        original = envelope.encrypt_one
        calls = 0
        def fail_second(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise backup.BackupError("synthetic failure")
            return original(*args)
        with mock.patch.object(envelope, "encrypt_one", side_effect=fail_second):
            with self.assertRaises(backup.BackupError):
                self.export()
        self.assertFalse((self.root / "cipher" / self.generation.name).exists())
        self.assertFalse(list((self.root / "cipher").glob(".encrypted-stage-*")))
        backup.verify_generation(self.generation, time.monotonic()+10)
        self.assertTrue(self.export().is_dir())

    def test_invalid_key_or_destination_fails_before_export(self):
        with self.assertRaises(backup.BackupError):
            self.export("invalid")
        with self.assertRaises(backup.BackupError):
            envelope.export_generation(self.generation, self.generation.parent, self.sender, self.subkey)


if __name__ == "__main__":
    unittest.main()
