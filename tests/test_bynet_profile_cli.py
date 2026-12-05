"""Synthetic TLS rendering and private CLI publication tests."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from backend.bynet import cli, private, profile
from backend.bynet.errors import Error
from backend.bynet.state import Store
from scripts import external_client_profile as renderer
from test_bynet_state import REQUEST


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_temp = tempfile.TemporaryDirectory(prefix="bynet-render-ca-")
        root = Path(cls.cert_temp.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=synthetic.invalid", "-addext", "subjectAltName=DNS:synthetic.invalid",
                        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", str(root / "key"), "-out", str(root / "ca")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=20)
        cls.ca = (root / "ca").read_text()

    @classmethod
    def tearDownClass(cls):
        cls.cert_temp.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-render-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store.initialize(self.root)
        self.addCleanup(self.store.close)
        self.settings = profile.Settings("192.0.2.1", "synthetic.invalid", self.ca, 19000, 19100,
                                         "/synthetic/xray", "26.2.6", "/synthetic/cert", "/synthetic/key")

    def register(self, platform="android", core_version="1.12.0"):
        device, _ = self.store.create(dict(REQUEST, platform=platform, core_version=core_version))
        identity = device["id"]
        self.store.begin_epoch(identity)
        self.store.acknowledge(identity, self.store.clock() + 7, self.settings.fingerprint())
        return identity

    def test_android_fix_tls_and_destination_logging_disabled_in_copy(self):
        identity = self.register()
        # The canonical renderer deliberately rejects documentation IPv4 ranges.
        # Bypass ONLY that public-address check for the synthetic fixture.
        with mock.patch.object(renderer, "_common", return_value="192.0.2.1"):
            rendered = profile.render(self.store, identity, self.settings)
            original = renderer.render_tls("192.0.2.1", 19000, self.store.get(identity)["transport_id"], self.ca,
                                           server_name="synthetic.invalid", mode="android")
        self.assertTrue(rendered["route"]["auto_detect_interface"])
        self.assertEqual(rendered["log"], {"disabled": True})
        self.assertFalse(original["log"]["disabled"])
        self.assertEqual(original["log"]["level"], "info")
        outbound = rendered["outbounds"][0]
        self.assertTrue(outbound["uuid"] == self.store.get(identity)["transport_id"], "Profile uses an unregistered credential")
        self.assertFalse(outbound["tls"]["insecure"])
        self.assertEqual(outbound["tls"]["min_version"], "1.2")
        self.assertEqual(outbound["tls"]["certificate"], self.ca.strip())
        self.assertIsNone(self.store.status(identity)["activated_at"])

    def test_ios_unique_registered_port_and_download_denial(self):
        self.register()
        identity = self.register("ios")
        with mock.patch.object(renderer, "_common", return_value="192.0.2.1"):
            rendered = profile.render(self.store, identity, self.settings)
        self.assertEqual(rendered["outbounds"][0]["server_port"], 19001)
        self.assertNotIn("auto_detect_interface", rendered["route"])
        self.store.mutate(identity, "disable", {})
        with self.assertRaises(Error):
            profile.render(self.store, identity, self.settings)
        self.store.mutate(identity, "enable", {})
        with self.assertRaises(Error):
            profile.render(self.store, identity, self.settings)  # Pending new policy revision.

    def test_bad_ca_and_unknown_credentials_do_not_publish_profiles(self):
        identity = self.register()
        bad = profile.Settings(**dict(self.settings.__dict__, ca_pem="not a certificate"))
        self.store.acknowledge(identity, self.store.clock() + 7, bad.fingerprint())
        with self.assertRaises(Error):
            profile.render(self.store, identity, bad)
        with self.assertRaises(Error):
            profile.render(self.store, "0" * 32, self.settings)

    def test_mismatched_runtime_connection_settings_are_unavailable(self):
        identity = self.register()
        wrong = profile.Settings(**dict(self.settings.__dict__, port_start=19500))
        with self.assertRaises(Error) as caught:
            profile.render(self.store, identity, wrong)
        self.assertEqual(caught.exception.code, "unavailable")

    def test_explicit_1_14_7_target_retains_mobile_renderer_contract(self):
        for platform in ("android", "ios"):
            identity = self.register(platform, "1.14.7")
            with mock.patch.object(renderer, "_common", return_value="192.0.2.1"):
                rendered = profile.render(self.store, identity, self.settings)
            self.assertEqual(rendered["inbounds"][0]["type"], "tun")
            self.assertFalse(rendered["outbounds"][0]["tls"]["insecure"])
            self.assertEqual(rendered["route"].get("auto_detect_interface", False), platform == "android")

    def test_policy_rechecked_after_slow_certificate_validation(self):
        identity = self.register()
        def validate(*_):
            self.store.mutate(identity, "revoke", {})
        with mock.patch.object(renderer, "_common", return_value="192.0.2.1"), mock.patch.object(profile, "validate_ca", side_effect=validate):
            with self.assertRaises(Error) as caught:
                profile.render(self.store, identity, self.settings)
        self.assertEqual(caught.exception.code, "policy_denied")

    def test_https_envelope_urls_only_when_explicit(self):
        identity = self.register()
        settings = profile.Settings(**dict(self.settings.__dict__, public_base_url="https://synthetic.invalid"))
        token = "synthetic-test-only"
        result = profile.envelope(self.store.status(identity), token, settings)
        self.assertEqual(result["subscription_url"], "https://synthetic.invalid/s/" + token + "/profile.json")
        self.assertEqual(result["status_url"], "https://synthetic.invalid/s/" + token + "/status")
        self.assertIsNone(profile.envelope(result["device"], token, None)["subscription_url"])


class CLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-cli-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"

    def run_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(["--state", str(self.state), *map(str, args)])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_init_create_rotate_and_list_publish_privately(self):
        self.assertEqual(self.run_cli("init")[0], 0)
        request = self.root / "request.json"
        private.write_new(request, json.dumps(REQUEST))
        output = self.root / "envelope.json"
        code, stdout, stderr = self.run_cli("create", "--input", request, "--output", output)
        self.assertEqual((code, stderr), (0, ""))
        envelope = json.loads(private.read(output))
        token = envelope["client_token"]
        self.assertFalse(token in stdout, "CLI printed an issued token")
        self.assertNotIn(str(output), stdout)
        rotate = self.root / "rotation.json"
        code, stdout, stderr = self.run_cli("device", "rotate-token", "--id", envelope["device"]["id"], "--output", rotate)
        self.assertEqual(code, 0)
        rotated = json.loads(private.read(rotate))
        self.assertTrue(token != rotated["client_token"], "Token rotation reused old token")
        with contextlib.closing(Store(self.state)) as store:
            with self.assertRaises(Error):
                store.authenticate(token)
            self.assertEqual(store.authenticate(rotated["client_token"]), envelope["device"]["id"])
        code, stdout, stderr = self.run_cli("list")
        self.assertEqual(code, 0)
        self.assertFalse(rotated["client_token"] in stdout, "CLI listing exposed token")
        self.assertNotIn(str(self.state), stdout + stderr)

    def test_dry_run_is_deterministic_without_state_or_processes(self):
        with mock.patch("subprocess.Popen", side_effect=AssertionError("No process in dry run")):
            first = self.run_cli("--dry-run", "init")
            second = self.run_cli("--dry-run", "init")
            self.assertEqual(first, second)
            self.assertFalse(self.state.exists())
            request = self.root / "request.json"
            private.write_new(request, json.dumps(REQUEST))
            self.assertEqual(self.run_cli("--dry-run", "create", "--input", request, "--output", self.root / "unused")[0], 0)
            self.assertFalse((self.root / "unused").exists())

    def test_existing_output_cannot_lose_new_token_or_change_state(self):
        self.run_cli("init")
        request = self.root / "request.json"
        private.write_new(request, json.dumps(REQUEST))
        output = self.root / "existing"
        private.write_new(output, "synthetic")
        self.assertEqual(self.run_cli("create", "--input", request, "--output", output)[0], 2)
        with contextlib.closing(Store(self.state)) as store:
            self.assertEqual(store.listing(), [])

    def test_permission_failure_is_sanitized(self):
        self.run_cli("init")
        path = self.root / "synthetic-sensitive-path"
        path.write_text("synthetic-secret")
        path.chmod(0o644)
        code, stdout, stderr = self.run_cli("create", "--input", path, "--output", self.root / "unused")
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertNotIn(str(path), stderr)
        self.assertNotIn("synthetic-secret", stderr)


if __name__ == "__main__":
    unittest.main()
