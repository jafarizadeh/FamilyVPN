"""Real OpenSSL, synthetic certificates and a disposable trust store; no network."""
import base64
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from backend.bynet import private, runtime
from backend.bynet.errors import Error


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for offline TLS checks")
class SystemTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="bynet-synthetic-tls-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)

        def openssl(*args):
            result = subprocess.run(["openssl", *map(str, args)], cwd=cls.root,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10)
            if result.returncode:
                raise AssertionError("Synthetic certificate generation failed")

        cls.openssl = staticmethod(openssl)
        for name in ("root", "other"):
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", name + ".key", "-out", name + ".pem", "-days", "2",
                    "-subj", "/CN=Synthetic " + name, "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        (cls.root / "intermediate.ext").write_text(
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", "intermediate.key", "-out", "intermediate.csr", "-subj", "/CN=Synthetic intermediate")
        openssl("x509", "-req", "-in", "intermediate.csr", "-CA", "root.pem", "-CAkey", "root.key",
                "-set_serial", "2", "-out", "intermediate.pem", "-days", "2", "-extfile", "intermediate.ext")
        (cls.root / "index").write_text("")
        (cls.root / "serial").write_text("10\n")
        (cls.root / "issuer.conf").write_text(
            "[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\nserial=serial\n"
            "new_certs_dir=.\ncertificate=intermediate.pem\nprivate_key=intermediate.key\n"
            "default_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n")
        for name, purpose in (("leaf", "serverAuth"), ("expired", "serverAuth"), ("client", "clientAuth")):
            (cls.root / (name + ".ext")).write_text(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                f"extendedKeyUsage={purpose}\nsubjectAltName=DNS:vpn.example.test\n")
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=vpn.example.test")
            if name == "expired":
                openssl("ca", "-batch", "-config", "issuer.conf", "-in", "expired.csr", "-out", "expired.pem",
                        "-startdate", "20000101000000Z", "-enddate", "20000102000000Z", "-notext",
                        "-extfile", "expired.ext")
            else:
                openssl("x509", "-req", "-in", name + ".csr", "-CA", "intermediate.pem", "-CAkey", "intermediate.key",
                        "-set_serial", "3", "-out", name + ".pem", "-days", "2", "-extfile", name + ".ext")
        for path in cls.root.iterdir():
            path.chmod(0o600)
        (cls.root / "empty-trust-dir").mkdir(mode=0o700)

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="case-", dir=self.root)
        self.addCleanup(self.case.cleanup)
        self.case_root = Path(self.case.name)
        # OpenSSL default lookup remains exercised; override only in this test
        # process, never change the machine's installed trust anchors.
        self.environment = mock.patch.dict(os.environ, {
            "SSL_CERT_FILE": str(self.root / "root.pem"),
            "SSL_CERT_DIR": str(self.root / "empty-trust-dir"),
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def pem(self, name):
        return (self.root / (name + ".pem")).read_text()

    def settings(self, leaf="leaf", *, chain=None, **changes):
        path = self.case_root / "fullchain.pem"
        private.write_new(path, self.pem(leaf) + self.pem("intermediate") if chain is None else chain)
        return SimpleNamespace(certificate_file=str(path), key_file=str(self.root / (leaf + ".key")),
                               server_name="vpn.example.test", **dict({"tls_trust": "system", "ca_pem": ""}, **changes))

    def verify(self, settings):
        work = self.case_root / "work"
        work.mkdir(mode=0o700)
        runtime.tls_preflight(settings, work)
        return work

    def test_system_chain_uses_default_store_and_untrusted_intermediate(self):
        work = self.verify(self.settings())
        self.assertFalse((work / "ca.pem").exists())
        self.assertEqual((work / "intermediates.pem").read_text(), self.pem("intermediate"))

    def test_missing_intermediate_rejected(self):
        with self.assertRaises(Error):
            self.verify(self.settings(chain=self.pem("leaf")))

    def test_supplied_root_cannot_become_trusted(self):
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(self.root / "other.pem")}):
            with self.assertRaises(Error):
                self.verify(self.settings(chain=self.pem("leaf") + self.pem("intermediate") + self.pem("root"),
                                          ca_pem=self.pem("root")))

    def test_hostname_mismatch_rejected(self):
        settings = self.settings()
        settings.server_name = "wrong.example.test"
        with self.assertRaises(Error):
            self.verify(settings)

    def test_key_mismatch_rejected(self):
        settings = self.settings()
        settings.key_file = str(self.root / "other.key")
        with self.assertRaises(Error):
            self.verify(settings)

    def test_expired_leaf_rejected(self):
        with self.assertRaises(Error):
            self.verify(self.settings("expired"))

    def test_client_only_certificate_rejected(self):
        with self.assertRaises(Error):
            self.verify(self.settings("client"))

    def test_legacy_settings_without_trust_attribute(self):
        settings = self.settings(ca_pem=self.pem("root"))
        del settings.tls_trust
        self.assertTrue((self.verify(settings) / "ca.pem").exists())

    def test_legacy_private_ca_succeeds_without_matching_system_root(self):
        # A supplied root is an anchor only in the explicitly private branch.
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(self.root / "other.pem")}):
            self.verify(self.settings(tls_trust="private_ca", ca_pem=self.pem("root")))

    def test_private_ca_does_not_fall_back_to_system_anchors(self):
        with self.assertRaises(Error):
            self.verify(self.settings(tls_trust="private_ca", ca_pem=self.pem("other")))

    def test_unknown_trust_mode_rejected(self):
        with self.assertRaises(Error):
            self.verify(self.settings(tls_trust="insecure"))

    def test_malformed_pem_extras_and_bounds(self):
        leaf = self.pem("leaf")
        der = base64.b64decode("".join(leaf.splitlines()[1:-1]))
        junk_der = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der + b"junk").decode() + "\n-----END CERTIFICATE-----\n"
        invalid = ["", "garbage" + leaf, leaf + "garbage", leaf + leaf, leaf * 9,
                   leaf + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                   leaf + "-----BEGIN TRUSTED CERTIFICATE-----\nAAAA\n-----END TRUSTED CERTIFICATE-----\n",
                   leaf + "-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n",
                   leaf.replace("END CERTIFICATE", "END UNKNOWN"), junk_der, " " * 16385]
        for value in invalid:
            with self.subTest(case=invalid.index(value)), self.assertRaises(Error):
                runtime.certificate_chain(value)
        self.assertEqual(runtime.certificate_chain(" \n" + leaf.replace("\n", "\r\n") + "\t"), [leaf])

    def test_valid_der_framing_with_invalid_x509_is_rejected_by_openssl(self):
        invalid_der = b"\x30\x81\x80" + b"\x00" * 128
        invalid_pem = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(invalid_der).decode() + "\n-----END CERTIFICATE-----\n"
        with self.assertRaises(Error):
            self.verify(self.settings(chain=self.pem("leaf") + invalid_pem))

    def test_controller_start_runs_actual_tls_preflight(self):
        settings = self.settings()
        binary = self.case_root / "synthetic-engine"
        binary.write_text("#!/bin/sh\nprintf 'Xray 26.2.6\\n'\n")
        binary.chmod(0o700)
        settings.xray_binary, settings.xray_version = str(binary), "26.2.6"
        store = SimpleNamespace(root=self.case_root, _check_file=private.read, runtime_rows=lambda: [])
        controller = runtime.Controller(store, settings)
        self.addCleanup(controller.close)
        controller.start()
        self.assertTrue(controller.ready)


class BoundedCommandTests(unittest.TestCase):
    def test_output_limits_and_timeout(self):
        def run(code, **kwargs):
            return runtime.checked([sys.executable, "-c", code], **kwargs)
        self.assertEqual(run("print('synthetic')"), "synthetic\n")
        self.assertEqual(len(run("import os; os.write(1, b'x' * 65536)")), 65536)
        for code in ("import os; os.write(1, b'x' * 65537)", "raise SystemExit(1)",
                     "import os; os.write(1, bytes([255]))"):
            with self.assertRaises(Error):
                run(code)
        with self.assertRaises(Error):
            run("import time; time.sleep(5)", timeout=.1)
        self.assertEqual(run("import os; os.write(2, b'x' * 1000000)"), "")


if __name__ == "__main__":
    unittest.main()
