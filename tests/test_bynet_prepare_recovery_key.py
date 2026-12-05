"""Public-metadata parser and private-file fixtures only; no real keyring."""
import tempfile
import shutil
import subprocess
import time
from pathlib import Path
import unittest

from scripts import bynet_prepare_recovery_key as key


def listing(sub=True, uid=key.UID_TEXT, expire="2000000000"):
    pub = ["pub", "u", "255", "22", "A"*16, "1800000000", expire, "", "", "", "", "cEC"]
    fpr = ["fpr", "", "", "", "", "", "", "", "", "A"*40]
    identity = ["uid", "u", "", "", "", "1800000000", "", "", "", uid]
    rows = [pub, fpr, identity]
    if sub:
        rows.extend([["sub", "u", "255", "18", "B"*16, "1800000000", expire, "", "", "", "", "e"],
                     ["fpr", "", "", "", "", "", "", "", "", "B"*40]])
    return "\n".join(":".join(r) for r in rows)


class KeyPreparationTests(unittest.TestCase):
    def test_empty_and_partial_keyring(self):
        self.assertEqual(key.parse_public_listing("", 1800000000), (None, None))
        primary, sub = key.parse_public_listing(listing(False), 1800000000)
        self.assertEqual(primary["fingerprint"], "A"*40)
        self.assertIsNone(sub)

    def test_exact_keyring(self):
        primary, sub = key.parse_public_listing(listing(), 1800000000)
        self.assertEqual((primary["fingerprint"], sub["fingerprint"]), ("A"*40, "B"*40))

    def test_expired_unknown_or_multiple_rejected(self):
        for raw in (listing(expire="1799999999"), listing(uid="Other"),
                    listing()+"\n"+listing(), listing().replace(":18:", ":1:"),
                    listing().replace("B"*40, "invalid")):
            with self.subTest(raw_length=len(raw)), self.assertRaises(RuntimeError):
                key.parse_public_listing(raw, 1800000000)

    def test_public_artifact_is_private_idempotent_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "public"
            key.write_public_file(p, b"synthetic-public")
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            key.write_public_file(p, b"synthetic-public")
            with self.assertRaises(RuntimeError):
                key.write_public_file(p, b"changed")
            self.assertEqual(p.read_bytes(), b"synthetic-public")
            p.unlink()
            p.symlink_to(Path(root) / "absent")
            with self.assertRaises(OSError):
                key.write_public_file(p, b"synthetic")

    @unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgconf"), "GnuPG unavailable")
    def test_real_disposable_public_listing(self):
        # Unprotected keys are allowed only for this disposable test fixture.
        with tempfile.TemporaryDirectory(prefix="bynet-key-parser-test-") as temp:
            home = Path(temp)
            base = [key.GPG, "--no-options", "--homedir", str(home), "--batch", "--no-tty"]
            def run(*args):
                return subprocess.run(base + list(args), capture_output=True,
                                      timeout=15, check=True).stdout
            def listing():
                return key.parse_public_listing(run("--with-colons", "--with-fingerprint",
                    "--with-subkey-fingerprint", "--list-keys").decode(), time.time())
            try:
                self.assertEqual(listing(), (None, None))
                run("--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key",
                    key.UID_TEXT, "ed25519", "cert", "1d")
                primary, subkey = listing()
                self.assertIsNone(subkey)
                run("--pinentry-mode", "loopback", "--passphrase", "", "--quick-add-key",
                    primary["fingerprint"], "cv25519", "encr", "1d")
                primary, subkey = listing()
                self.assertNotEqual(primary["fingerprint"], subkey["fingerprint"])
                public = run("--armor", "--export", primary["fingerprint"])
                self.assertTrue(public.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"))
            finally:
                subprocess.run(["/usr/bin/gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                               capture_output=True, timeout=5)
