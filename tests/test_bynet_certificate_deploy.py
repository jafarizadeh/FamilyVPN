"""Offline publication and restart recovery with disposable keys and mocked systemd."""
import hashlib
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from backend.bynet.errors import Error
from scripts import bynet_certificate_deploy as deploy


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
class CertificateDeployTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.certs = Path(temp.name)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cls.certs, check=True, timeout=10,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-out", "ca.pem", "-keyout", "ca.key", "-days", "2",
                "-subj", "/CN=Offline Test", "-addext", "basicConstraints=critical,CA:TRUE")
        (cls.certs / "ext").write_text("subjectAltName=DNS:vpn.example.test\nextendedKeyUsage=serverAuth\n")
        for n in ("1", "2", "3"):
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-out", "req", "-keyout", f"privkey{n}.pem", "-subj", "/CN=vpn.example.test")
            openssl("x509", "-req", "-in", "req", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", n,
                    "-days", "2", "-extfile", "ext", "-out", f"fullchain{n}.pem")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.uid = os.geteuid()
        self.dest = self.root / "dest"
        self.dest.mkdir()
        self.live = self.root / "live/bynet"
        self.archive = self.root / "archive/bynet"
        self.live.mkdir(parents=True)
        self.archive.mkdir(parents=True)
        self.link(1)
        for n in ("1", "2", "3"):
            for name in deploy.FILES:
                filename = name.replace(".pem", n + ".pem")
                shutil.copyfile(self.certs / filename, self.archive / filename)
                (self.archive / filename).chmod(0o600 if name == "privkey.pem" else 0o644)
        # Production rejects the world-writable /tmp ancestor. The synthetic
        # fixture lives there; keep the directory and file checks in lineage.
        self.trust = mock.patch.object(deploy, "trusted_path")
        self.trust.start()
        self.addCleanup(self.trust.stop)
        self.env = mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(self.certs / "ca.pem"),
                                                "SSL_CERT_DIR": str(self.root / "empty")})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.service = self.enter_patch(mock.patch.object(deploy, "service"))

    def enter_patch(self, patch):
        value = patch.start()
        self.addCleanup(patch.stop)
        return value

    def link(self, n):
        for name in deploy.FILES:
            path = self.live / name
            path.unlink(missing_ok=True)
            path.symlink_to("../../archive/bynet/" + name.replace(".pem", str(n) + ".pem"))

    def run_deploy(self, mode, **kwargs):
        return deploy.deploy(self.dest, self.uid, "vpn.example.test", mode, config=self.root, **kwargs)

    def test_validate_first_install_and_metadata(self):
        self.assertEqual(self.run_deploy("dry-run")[0], "validated")
        self.assertEqual(list(self.dest.iterdir()), [])
        _, digest = self.run_deploy("install")
        leaf = ssl.PEM_cert_to_DER_cert((self.certs / "fullchain1.pem").read_text())
        self.assertEqual(digest, hashlib.sha256(leaf).hexdigest())
        self.assertEqual(self.run_deploy("renew")[0], "unchanged")
        for name in deploy.FILES:
            info = (self.dest / "current" / name).lstat()
            self.assertEqual((info.st_uid, info.st_nlink, stat.S_IMODE(info.st_mode)), (self.uid, 1, 0o400))
        self.service.assert_not_called()

    def test_rotation_retention_rollback_and_unit_scope(self):
        self.run_deploy("install")
        self.link(2)
        with self.assertRaises(ValueError):
            self.run_deploy("install")
        target = "bynet-public-gateway.service"
        _, previous = self.run_deploy("renew", unit=target)
        self.link(3)
        self.assertEqual(self.run_deploy("renew", unit=target)[0], "refreshed")
        self.assertEqual(self.service.call_args_list, [
            mock.call(action, target) for action in ("is-active", "try-restart", "is-active") * 2])
        self.assertEqual({p.name for p in self.dest.iterdir()}, {"current", "standby"})
        with self.assertRaises(ValueError):
            self.run_deploy("rollback", expected="0" * 64)
        self.assertEqual(self.run_deploy("rollback", expected=previous, unit=target), ("restored-files", previous))
        self.assertEqual((self.dest / "current/fullchain.pem").read_bytes(),
                         (self.certs / "fullchain2.pem").read_bytes())

    def test_rollback_promotes_fresh_inodes_from_validated_snapshot(self):
        _, old = self.run_deploy("install")
        self.link(2)
        self.run_deploy("renew")
        key = self.dest / "standby/privkey.pem"
        verify = deploy.verify

        def change_after_check(pair, name, workspace):
            result = verify(pair, name, workspace)
            key.chmod(0o600)
            key.write_bytes(b"synthetic stale descriptor write")
            key.chmod(0o400)
            return result

        with mock.patch.object(deploy, "verify", side_effect=change_after_check):
            self.run_deploy("rollback", expected=old)
        self.assertEqual((self.dest / "current/privkey.pem").read_bytes(),
                         (self.certs / "privkey1.pem").read_bytes())
        self.assertEqual(self.run_deploy("confirm", expected=old), ("operator-confirmed", old))
        self.service.assert_not_called()

    def test_retry_after_interrupted_restart(self):
        self.run_deploy("install")
        self.link(2)
        self.service.side_effect = [None, RuntimeError("interrupted")]
        with self.assertRaises(RuntimeError):
            self.run_deploy("renew", unit="bynet-public-gateway.service")
        self.assertTrue((self.dest / "activation-pending").exists())
        self.service.reset_mock(side_effect=True)
        self.assertEqual(self.run_deploy("renew", unit="bynet-public-gateway.service")[0], "refreshed")
        self.assertFalse((self.dest / "activation-pending").exists())
        self.assertEqual(self.run_deploy("renew", unit="bynet-public-gateway.service")[0], "unchanged")

    def test_newer_lineage_keeps_last_standby_after_failed_restart(self):
        _, good = self.run_deploy("install")
        self.link(2)
        self.service.side_effect = [None, RuntimeError("interrupted")]
        with self.assertRaises(RuntimeError):
            self.run_deploy("renew", unit="bynet-public-gateway.service")
        self.link(3)
        with self.assertRaises(ValueError):
            self.run_deploy("renew", unit="bynet-public-gateway.service")
        self.assertEqual(self.run_deploy("rollback", expected=good, unit="bynet-public-gateway.service"),
                         ("restored-files", good))
        self.assertFalse((self.dest / "activation-pending").exists())

    def test_runtime_publishes_without_stopping_or_acknowledging_workers(self):
        _, old = self.run_deploy("install")
        self.link(2)
        result, new = self.run_deploy("renew")
        self.assertEqual(result, "runtime-verification-pending")
        self.assertEqual(self.run_deploy("renew"), (result, new))
        with self.assertRaises(ValueError):
            self.run_deploy("confirm", expected=old)
        self.link(3)
        with self.assertRaises(ValueError):
            self.run_deploy("renew")
        self.assertEqual(self.run_deploy("confirm", expected=new), ("operator-confirmed", new))
        self.assertEqual(self.run_deploy("renew")[0], "runtime-verification-pending")
        self.service.assert_not_called()

    def test_key_and_hostname_verified_before_change(self):
        self.run_deploy("install")
        self.link(2)
        bad = self.archive / "privkey2.pem"
        bad.write_bytes((self.certs / "privkey1.pem").read_bytes())
        with self.assertRaises(Error):
            self.run_deploy("renew")
        self.link(1)
        with self.assertRaises(Error):
            deploy.deploy(self.dest, self.uid, "wrong.example.test", "dry-run", config=self.root)
        self.assertEqual({p.name for p in self.dest.iterdir()}, {"current"})
        self.service.assert_not_called()

    def test_lineage_escape_generation_and_permissions(self):
        key = self.live / "privkey.pem"
        for target in ("../../archive/bynet/privkey2.pem", "../../../staging/live/bynet/privkey.pem",
                       str(self.certs / "privkey1.pem"), "../../archive/bynet/privkey01.pem"):
            key.unlink()
            key.symlink_to(target)
            with self.assertRaises(ValueError):
                self.run_deploy("install")
        self.link(1)
        archived = self.archive / "privkey1.pem"
        archived.chmod(0o644)
        with self.assertRaises(ValueError):
            self.run_deploy("install")
        archived.unlink()
        archived.symlink_to(self.certs / "privkey1.pem")
        with self.assertRaises(OSError):
            self.run_deploy("install")
        self.assertFalse(list(self.dest.iterdir()))

    def test_damaged_active_fails_closed(self):
        self.run_deploy("install")
        key = self.dest / "current/privkey.pem"
        os.link(key, self.root / "alias")
        self.link(2)
        with self.assertRaises(ValueError):
            self.run_deploy("renew")
        self.service.assert_not_called()

    def test_failed_exchange_retains_active_and_is_retryable(self):
        self.run_deploy("install")
        self.link(2)
        with mock.patch.object(deploy, "exchange", side_effect=OSError("unsupported")):
            with self.assertRaises(OSError):
                self.run_deploy("renew", unit="bynet-public-gateway.service")
        self.assertEqual((self.dest / "current/fullchain.pem").read_bytes(),
                         (self.certs / "fullchain1.pem").read_bytes())
        self.assertEqual(self.run_deploy("renew", unit="bynet-public-gateway.service")[0], "refreshed")

    def test_lock_blocks_second_writer(self):
        self.run_deploy("install")
        self.link(2)
        fd = os.open(self.dest, os.O_RDONLY | os.O_DIRECTORY)
        try:
            deploy.fcntl.flock(fd, deploy.fcntl.LOCK_EX | deploy.fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_deploy("renew")
        finally:
            os.close(fd)
        self.service.assert_not_called()

    def test_inactive_consumer_prevents_publication(self):
        self.run_deploy("install")
        self.link(2)
        self.service.side_effect = subprocess.CalledProcessError(3, "mocked")
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_deploy("renew", unit="bynet-public-gateway.service")
        self.assertEqual({p.name for p in self.dest.iterdir()}, {"current"})
        self.assertEqual(self.service.call_args_list, [mock.call("is-active", "bynet-public-gateway.service")])

    def test_symlink_and_writable_ancestors_refused(self):
        self.trust.stop()
        self.archive.parent.chmod(0o777)
        with self.assertRaises(ValueError):
            deploy.trusted_path(self.archive)
        self.archive.parent.chmod(0o700)
        link = self.root / "linked"
        link.symlink_to(self.archive, target_is_directory=True)
        with self.assertRaises(ValueError):
            deploy.trusted_path(link)
        with self.assertRaises(ValueError):
            deploy.trusted_path(Path("relative"))


if __name__ == "__main__":
    unittest.main()
