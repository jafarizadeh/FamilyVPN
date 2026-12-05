"""Subprocess contract tests for the reusable, offline profile generator.

Every certificate, endpoint and credential here is synthetic. The checker fixture
only reads the generated JSON; it never creates a connection or a VPN service.
"""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import warnings

from scripts import external_client_profile as renderer
from scripts import generate_client_profile as generator

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "generate_client_profile.py"
IDENT = "00000000-0000-4000-8000-000000000001"
OTHER_IDENT = "00000000-0000-4000-8000-000000000002"
PUBLIC_KEY = base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("=")
SHORT_ID = "0123456789abcdef"
ENDPOINT = "8.8.4.4"
# Public synthetic fixture, expired in 2020; its private key was discarded.
EXPIRED_CA = "-----BEGIN CERTIFICATE-----\nMIIDKzCCAhOgAwIBAgIUDmWNsuNXI0hVM510KW+C5O1c/xgwDQYJKoZIhvcNAQEL\nBQAwJTEjMCEGA1UEAwwaQnlOZXQgc3ludGhldGljIGV4cGlyZWQgQ0EwHhcNMjAw\nMTAxMDAwMDAwWhcNMjAwMTAyMDAwMDAwWjAlMSMwIQYDVQQDDBpCeU5ldCBzeW50\naGV0aWMgZXhwaXJlZCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\nANhs0PCGSRLtz2EcREOKKnQN50ifLE554DdsqJuKNyOTvZ36QAzPIbz00pAaO/Re\n27+nV3WCh6DEFwRWLWxwNG4KgnPDaDGyuxg55E3XlxV221CrMwmiieJ6kyXbxLPz\n+Wi85RFd42iFCM3MSs6h58exI9KtRUmhg98N7RIPV2UF+QTlYtBRwtRLO0ea8dhc\nvuY+PTLb76qywQKmfCFF9KhLX0vIT0Nv2yBp6fHIckGkHpNRWezWv+8y5SMWo6nE\nIwzWSpAdjuSXjZm7F6wldVoQ6YjUiDzBVKRtPZ+zxE54LiZGhmDCJ6+eeU1p8IR1\nje2rLSu66Hw3HGBWjbqOoP8CAwEAAaNTMFEwHQYDVR0OBBYEFGCCTV0k/LgZv7pw\nNmps0qpe9KDVMB8GA1UdIwQYMBaAFGCCTV0k/LgZv7pwNmps0qpe9KDVMA8GA1Ud\nEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAA9CTF304GOzRTIOngDu2BAE\nUTC6ta5ZlwmFaeKylvknXQYIg4naQWO9ylAHNsPYvB1m5gdZKLMemAlfyE6R436G\nFkrPK4aCDlZ8cy6BcqQ2XWjwgKh8mCK+4ZlWSyjgwIMFzd4KpGgfGrLCCsZDjrOb\nc04U5g68bhUVvhn8uHBrZ7ZKOP9Fv5wsFUGaCSxl5pYh8qMHboyRnLQeQYPO06yG\nXy+I++AZCHqibAYE0dAFA14a4sfZiq9h7yW3l/kwF2X+33yZLzV/5XktkbkminY4\n9eWf5o5IQWLX96ZaTk56gojB8a7Pr0ngUt2Hn7N8RuCFIyJRS537LezBNIQ/cMo=\n-----END CERTIFICATE-----\n"


class GeneratorCLITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_root = tempfile.TemporaryDirectory(prefix="bynet-cli-test-ca-")
        path = Path(cls.cert_root.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=ByNet CLI synthetic CA",
                        "-addext", "basicConstraints=critical,CA:TRUE",
                        "-keyout", str(path / "key"), "-out", str(path / "ca")],
                       capture_output=True, check=True, timeout=20)
        cls.ca = (path / "ca").read_text()

    @classmethod
    def tearDownClass(cls):
        cls.cert_root.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-cli-contract-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config_dir = self.root / "settings"
        self.config_dir.mkdir(mode=0o700)
        self.ca_path = self.config_dir / "ca.pem"
        self.ca_path.write_text(self.ca)
        self.ca_path.chmod(0o644)
        self.output_dir = self.root / "outputs"
        self.output_dir.mkdir(mode=0o700)
        self.output = self.output_dir / "phone.json"
        self.calls = self.root / "checker-calls.txt"

    def write_private(self, path, text):
        path.write_text(text)
        path.chmod(0o600)
        return path

    def connection(self, security="tls", **changes):
        config = {"security": security, "server": ENDPOINT, "server_port": 18444,
                  "server_name": "familyvpn-pilot.invalid", "uuid": IDENT}
        if security == "tls":
            config["ca_file"] = "ca.pem"
        else:
            config.update(server_port=443, server_name="www.example.org",
                          public_key=PUBLIC_KEY, short_id=SHORT_ID)
        config.update(changes)
        return config

    def config_file(self, config, name="server.json"):
        return self.write_private(self.config_dir / name, json.dumps(config))

    def checker(self, version="1.12.0", check_exit=0, leak=False):
        directory = self.root / "checker with spaces"
        directory.mkdir(mode=0o700, exist_ok=True)
        path = directory / ("sing-box-" + version + "-" + str(check_exit))
        source = r'''#!__PYTHON__
import json
from pathlib import Path
import stat
import sys
VERSION = __VERSION__
CHECK_EXIT = __CHECK_EXIT__
LEAK = __LEAK__
LOG = Path(__LOG__)
args = sys.argv[1:]
if "version" in args:
    with LOG.open("a") as out:
        out.write("version\n")
    print("sing-box version " + VERSION)
    print("Tags: with_utls,with_gvisor")
    raise SystemExit(0)
if "check" not in args:
    raise SystemExit(91)
with LOG.open("a") as out:
    out.write("check\n")
if "-c" in args:
    path = Path(args[args.index("-c") + 1])
elif "--config" in args:
    path = Path(args[args.index("--config") + 1])
else:
    raise SystemExit(92)
if stat.S_IMODE(path.stat().st_mode) != 0o600:
    raise SystemExit(93)
if stat.S_IMODE(path.parent.stat().st_mode) != 0o700:
    raise SystemExit(94)
profile = json.loads(path.read_text())
assert len(profile["outbounds"]) == 1
assert profile["outbounds"][0]["tls"]["insecure"] is False
if LEAK:
    print(json.dumps(profile))
    print(json.dumps(profile), file=sys.stderr)
raise SystemExit(CHECK_EXIT)
'''
        replacements = {"__PYTHON__": sys.executable, "__VERSION__": repr(version),
                        "__CHECK_EXIT__": str(check_exit), "__LEAK__": repr(leak),
                        "__LOG__": repr(str(self.calls))}
        for token, value in replacements.items():
            source = source.replace(token, value)
        path.write_text(source)
        path.chmod(0o755)
        return path

    def args(self, config, output=None, platform="ios", check="required", checker=None, core="1.12.0"):
        result = ["--server-config", str(config), "--platform", platform,
                  "--core-version", core, "--output", str(output or self.output), "--check", check]
        if checker is not None:
            result += ["--sing-box", str(checker)]
        return result

    def invoke(self, args, *, env=None, timeout=20):
        return subprocess.run([sys.executable, str(SCRIPT), *args], input="", text=True,
                              capture_output=True, cwd=REPO, env=env, timeout=timeout)

    def no_sensitive_output(self, result):
        output = result.stdout + result.stderr
        for value in (IDENT, OTHER_IDENT, PUBLIC_KEY, SHORT_ID, ENDPOINT,
                      "BEGIN CERTIFICATE", "BEGIN PRIVATE KEY"):
            self.assertNotIn(value, output)

    def assert_rejected(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())
        self.no_sensitive_output(result)

    def test_four_mobile_variants_equal_shared_renderer_and_keep_inputs_unchanged(self):
        checker = self.checker()
        for security in ("tls", "reality"):
            for platform in ("android", "ios"):
                with self.subTest(security=security, platform=platform):
                    config = self.config_file(self.connection(security))
                    before = config.read_bytes()
                    output = self.output_dir / (security + "-" + platform + ".json")
                    result = self.invoke(self.args(config, output=output, platform=platform, checker=checker))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    actual = json.loads(output.read_text())
                    if security == "tls":
                        expected = renderer.render_tls(ENDPOINT, 18444, IDENT, self.ca,
                                                       server_name="familyvpn-pilot.invalid", mode=platform)
                    else:
                        expected = renderer.render_reality(ENDPOINT, 443, IDENT, server_name="www.example.org",
                                                           public_key=PUBLIC_KEY, short_id=SHORT_ID, mode=platform)
                    self.assertEqual(actual, expected)
                    self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
                    self.assertEqual(config.read_bytes(), before)
                    self.no_sensitive_output(result)
        self.assertEqual(self.calls.read_text().splitlines().count("check"), 4)
        self.assertEqual({p.name for p in self.output_dir.iterdir()},
                         {"tls-android.json", "tls-ios.json", "reality-android.json", "reality-ios.json"})

    def test_os_alias_and_lab_profile_only_bind_loopback(self):
        config = self.config_file(self.connection("reality"))
        args = self.args(config, platform="lab", checker=self.checker())
        args[args.index("--platform")] = "--os"
        result = self.invoke(args)
        self.assertEqual(result.returncode, 0, result.stderr)
        inbound = json.loads(self.output.read_text())["inbounds"][0]
        self.assertEqual((inbound["type"], inbound["listen"]), ("mixed", "127.0.0.1"))
        self.no_sensitive_output(result)

    def test_relative_ca_and_uuid_file_resolve_from_config_directory(self):
        uuid_path = self.write_private(self.config_dir / "uuid.txt", IDENT + "\n")
        config_data = self.connection()
        config_data.pop("uuid")
        config_data["uuid_file"] = "uuid.txt"
        config = self.config_file(config_data)
        before = {p: p.read_bytes() for p in (config, uuid_path, self.ca_path)}
        result = self.invoke(self.args(config, checker=self.checker()))
        self.assertEqual(result.returncode, 0, result.stderr)
        outbound = json.loads(self.output.read_text())["outbounds"][0]
        self.assertEqual(outbound["uuid"], IDENT)
        self.assertEqual(outbound["tls"]["certificate"], self.ca.strip())
        self.assertNotIn("certificate_path", outbound["tls"])
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content)
        self.no_sensitive_output(result)

    def test_uuid_file_override_uses_registered_supplied_id_without_editing_config(self):
        config = self.config_file(self.connection("reality"))
        override = self.write_private(self.root / "override.txt", OTHER_IDENT)
        before = config.read_bytes()
        result = self.invoke(self.args(config, checker=self.checker()) + ["--uuid-file", str(override)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.output.read_text())["outbounds"][0]["uuid"], OTHER_IDENT)
        self.assertEqual(config.read_bytes(), before)
        self.no_sensitive_output(result)

    def test_noninteractive_missing_uuid_does_not_generate_one(self):
        data = self.connection("reality")
        data.pop("uuid")
        result = self.invoke(self.args(self.config_file(data), check="skip"))
        self.assert_rejected(result)

    def test_unknown_fields_and_private_keys_are_rejected_without_echo(self):
        for field in ("private_key", "key", "unrecognized"):
            with self.subTest(field=field):
                data = self.connection("reality", **{field: "NEVER_ECHO_SYNTHETIC_SECRET"})
                result = self.invoke(self.args(self.config_file(data), check="skip"))
                self.assert_rejected(result)
                self.assertNotIn("NEVER_ECHO_SYNTHETIC_SECRET", result.stdout + result.stderr)

    def test_duplicate_json_keys_and_ambiguous_credentials_are_rejected(self):
        data = self.connection("reality")
        raw = json.dumps(data)
        duplicate = raw[:-1] + ', "uuid": "' + OTHER_IDENT + '"}'
        config = self.write_private(self.config_dir / "duplicate.json", duplicate)
        self.assert_rejected(self.invoke(self.args(config, check="skip")))
        self.write_private(self.config_dir / "uuid.txt", OTHER_IDENT)
        data["uuid_file"] = "uuid.txt"
        self.assert_rejected(self.invoke(self.args(self.config_file(data), check="skip")))

    def test_config_weak_permissions_and_symlinks_are_rejected(self):
        config = self.config_file(self.connection("reality"))
        config.chmod(0o644)
        self.assert_rejected(self.invoke(self.args(config, check="skip")))
        config.chmod(0o600)
        link = self.config_dir / "linked.json"
        link.symlink_to(config)
        self.assert_rejected(self.invoke(self.args(link, check="skip")))
        self.assertTrue(link.is_symlink())

    def test_uuid_file_weak_permissions_and_symlinks_are_rejected(self):
        config = self.config_file(self.connection("reality"))
        uuid_path = self.write_private(self.root / "uuid.txt", OTHER_IDENT)
        uuid_path.chmod(0o644)
        args = self.args(config, check="skip")
        self.assert_rejected(self.invoke(args + ["--uuid-file", str(uuid_path)]))
        uuid_path.chmod(0o600)
        link = self.root / "uuid-link"
        link.symlink_to(uuid_path)
        self.assert_rejected(self.invoke(args + ["--uuid-file", str(link)]))

    def test_invalid_values_and_cross_protocol_fields_are_rejected(self):
        cases = [
            self.connection("reality", server="127.0.0.1"),
            self.connection("reality", server_port=True),
            self.connection("reality", server_port="443"),
            self.connection("reality", server_name="invalid"),
            self.connection("reality", uuid="NEVER_ECHO_BAD_UUID"),
            self.connection("reality", short_id="a"),
            self.connection("reality", public_key="not-a-key"),
            self.connection("reality", ca_file="ca.pem"),
            self.connection("tls", public_key=PUBLIC_KEY),
            self.connection("tls", ca_file="missing.pem"),
        ]
        for number, data in enumerate(cases):
            with self.subTest(case=number):
                result = self.invoke(self.args(self.config_file(data), check="skip"))
                self.assert_rejected(result)
                self.assertNotIn("NEVER_ECHO_BAD_UUID", result.stdout + result.stderr)

    def test_private_key_content_is_not_accepted_as_tls_ca(self):
        self.ca_path.write_text(self.ca + "\n-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----\n")
        result = self.invoke(self.args(self.config_file(self.connection()), check="skip"))
        self.assert_rejected(result)

    def test_existing_output_and_symlink_are_never_overwritten(self):
        config = self.config_file(self.connection("reality"))
        self.write_private(self.output, "keep-existing")
        result = self.invoke(self.args(config, checker=self.checker()))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output.read_text(), "keep-existing")
        self.no_sensitive_output(result)
        self.output.unlink()
        target = self.write_private(self.root / "sentinel.txt", "keep-target")
        self.output.symlink_to(target)
        result = self.invoke(self.args(config, check="skip"))
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(target.read_text(), "keep-target")
        self.no_sensitive_output(result)

    def test_failed_core_check_never_publishes_or_exposes_checker_output(self):
        config = self.config_file(self.connection())
        before = config.read_bytes()
        result = self.invoke(self.args(config, checker=self.checker(check_exit=7, leak=True)))
        self.assert_rejected(result)
        self.assertEqual(config.read_bytes(), before)
        self.assertEqual(list(self.output_dir.iterdir()), [])
        self.assertIn("check", self.calls.read_text().splitlines())

    def test_required_core_version_mismatch_does_not_publish(self):
        config = self.config_file(self.connection("reality"))
        result = self.invoke(self.args(config, checker=self.checker(version="1.14.6")))
        self.assert_rejected(result)

    def test_auto_core_version_mismatch_can_publish_with_explicit_version_status(self):
        config = self.config_file(self.connection("reality"))
        result = self.invoke(self.args(config, check="auto", checker=self.checker(version="1.14.6")))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.output.exists())
        self.assertIn("check", self.calls.read_text().splitlines())
        self.assertIn("1.12.0", result.stdout)
        self.assertIn("1.14.6", result.stdout)
        self.no_sensitive_output(result)

    def test_skip_is_explicit_and_never_invokes_checker(self):
        config = self.config_file(self.connection("reality"))
        result = self.invoke(self.args(config, check="skip", checker=self.checker(check_exit=7)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.output.exists())
        self.assertFalse(self.calls.exists())
        self.assertIn("NOT_RUN", result.stdout)
        self.no_sensitive_output(result)

    def test_auto_missing_binary_reports_not_run_but_explicit_bad_binary_fails(self):
        config = self.config_file(self.connection("reality"))
        env = os.environ.copy()
        empty = self.root / "empty-path"
        empty.mkdir(mode=0o700)
        env["PATH"] = str(empty)
        result = self.invoke(self.args(config, check="auto"), env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.output.exists())
        self.assertIn("NOT_RUN", result.stdout)
        self.no_sensitive_output(result)
        self.output.unlink()
        result = self.invoke(self.args(config, check="auto", checker=self.root / "absent-binary"))
        self.assert_rejected(result)

    def test_required_missing_binary_rejects_output(self):
        config = self.config_file(self.connection("reality"))
        env = os.environ.copy()
        empty = self.root / "empty-path"
        empty.mkdir(mode=0o700)
        env["PATH"] = str(empty)
        result = self.invoke(self.args(config), env=env)
        self.assert_rejected(result)

    def test_unsupported_or_malformed_target_core_version_is_rejected(self):
        config = self.config_file(self.connection("reality"))
        for version in ("1.11.0", "latest", "1.12"):
            with self.subTest(version=version):
                self.assert_rejected(self.invoke(self.args(config, check="skip", core=version)))

    def test_noninteractive_missing_required_arguments_fails(self):
        result = self.invoke([])
        self.assertNotEqual(result.returncode, 0)
        self.no_sensitive_output(result)
        self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_saved_config_is_private_reusable_and_only_written_after_success(self):
        config = self.config_file(self.connection())
        saved_dir = self.root / "saved"
        saved_dir.mkdir(mode=0o700)
        saved = saved_dir / "connection.json"
        result = self.invoke(self.args(config, checker=self.checker()) + ["--save-config", str(saved)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
        first = json.loads(self.output.read_text())
        self.output.unlink()
        again = self.invoke(self.args(saved, checker=self.checker()))
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(json.loads(self.output.read_text()), first)
        self.no_sensitive_output(result)
        self.no_sensitive_output(again)

    def test_failed_check_does_not_save_reusable_config(self):
        config = self.config_file(self.connection())
        saved = self.root / "must-not-exist.json"
        result = self.invoke(self.args(config, checker=self.checker(check_exit=7)) + ["--save-config", str(saved)])
        self.assert_rejected(result)
        self.assertFalse(saved.exists())


    def invoke_interactive(self, args, *, answers=(), credentials=(), tty=True):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
             mock.patch.object(generator.sys.stdin, "isatty", return_value=tty), \
             mock.patch("builtins.input", side_effect=answers) as prompts, \
             mock.patch.object(generator.getpass, "getpass", side_effect=credentials) as passwords:
            status = generator.main(args)
        return SimpleNamespace(returncode=status, stdout=stdout.getvalue(), stderr=stderr.getvalue()), prompts, passwords

    def test_wizard_loads_settings_and_requests_os_core_and_uuid_privately(self):
        data = self.connection()
        data.pop("uuid")
        config = self.config_file(data)
        before = config.read_bytes()
        result, prompts, passwords = self.invoke_interactive(
            ["--interactive", "--server-config", str(config), "--sing-box", str(self.checker())],
            answers=["2", "1.12.0", str(self.output), ""], credentials=[IDENT])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(prompts.call_count, 4)
        self.assertEqual(passwords.call_count, 1)
        self.assertIn("UUID", passwords.call_args.args[0])
        self.assertEqual(json.loads(self.output.read_text())["outbounds"][0]["uuid"], IDENT)
        self.assertEqual(config.read_bytes(), before)
        self.no_sensitive_output(result)

    def test_wizard_manual_reality_builds_complete_android_profile(self):
        result, prompts, passwords = self.invoke_interactive(
            ["--interactive", "--sing-box", str(self.checker())],
            answers=["", "2", ENDPOINT, "www.example.org", "443", "1", "1.12.0", str(self.output), ""],
            credentials=[PUBLIC_KEY, SHORT_ID, IDENT])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(passwords.call_count, 3)
        profile = json.loads(self.output.read_text())
        self.assertEqual(profile, renderer.render_reality(
            ENDPOINT, 443, IDENT, server_name="www.example.org", public_key=PUBLIC_KEY,
            short_id=SHORT_ID, mode="android"))
        self.assertIn("Vision", result.stdout)
        self.no_sensitive_output(result)

    def test_explicit_interactive_without_terminal_is_rejected(self):
        config = self.config_file(self.connection("reality"))
        result = self.invoke(self.args(config, check="skip") + ["--interactive"])
        self.assert_rejected(result)

    def test_wizard_cancellation_does_not_publish(self):
        data = self.connection("reality")
        data.pop("uuid")
        config = self.config_file(data)
        result, _, _ = self.invoke_interactive(
            self.args(config, check="skip") + ["--interactive"], credentials=KeyboardInterrupt)
        self.assertEqual(result.returncode, 130)
        self.assertFalse(self.output.exists())
        self.no_sensitive_output(result)

    def test_expired_ca_is_rejected_even_when_core_check_is_skipped(self):
        self.ca_path.write_text(EXPIRED_CA)
        self.ca_path.chmod(0o644)
        result = self.invoke(self.args(self.config_file(self.connection()), check="skip"))
        self.assert_rejected(result)
        self.assertIn("expiry", result.stderr.lower())

    def test_public_ca_readonly_modes_work_and_other_writers_are_rejected(self):
        config = self.config_file(self.connection())
        for mode in (0o444, 0o644, 0o640, 0o440):
            with self.subTest(mode=oct(mode)):
                self.ca_path.chmod(mode)
                result = self.invoke(self.args(config, check="skip"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(self.output.exists())
                self.output.unlink()
                self.no_sensitive_output(result)
        self.ca_path.chmod(0o666)
        self.assert_rejected(self.invoke(self.args(config, check="skip")))

    def test_readonly_secret_input_is_accepted_but_hardlinks_are_rejected(self):
        config = self.config_file(self.connection("reality"))
        config.chmod(0o400)
        result = self.invoke(self.args(config, check="skip"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o400)
        self.output.unlink()
        linked = self.root / "linked-settings"
        os.link(config, linked)
        self.assert_rejected(self.invoke(self.args(config, check="skip")))
        linked.unlink()
        uuid_path = self.write_private(self.root / "linked-uuid.txt", OTHER_IDENT)
        os.link(uuid_path, self.root / "second-uuid-link")
        self.assert_rejected(self.invoke(self.args(config, check="skip") + ["--uuid-file", str(uuid_path)]))

    def test_fifos_are_rejected_promptly_without_waiting_for_a_writer(self):
        fifo = self.root / "not-a-regular-file"
        os.mkfifo(fifo, 0o600)
        self.assert_rejected(self.invoke(self.args(fifo, check="skip"), timeout=2))
        config = self.config_file(self.connection("reality"))
        self.assert_rejected(self.invoke(
            self.args(config, check="skip") + ["--uuid-file", str(fifo)], timeout=2))
        tls_config = self.config_file(self.connection(ca_file=str(fifo)))
        self.assert_rejected(self.invoke(self.args(tls_config, check="skip"), timeout=2))

    def test_required_core_matching_normalizes_v_prefix_and_build_metadata(self):
        config = self.config_file(self.connection("reality"))
        result = self.invoke(self.args(config, checker=self.checker(version="1.12.0+synthetic"),
                                       core="v1.12.0+phone"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.output.exists())
        self.no_sensitive_output(result)

    def test_second_output_race_rolls_back_our_profile_and_preserves_competing_file(self):
        config = self.config_file(self.connection("reality"))
        saved = self.root / "racing-settings.json"
        real_link = os.link
        def racing_link(source, destination, *args, **kwargs):
            if Path(destination) == saved:
                saved.write_text("competing-file")
                saved.chmod(0o600)
            return real_link(source, destination, *args, **kwargs)
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(generator.os, "link", side_effect=racing_link), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = generator.main(self.args(config, check="skip") + ["--save-config", str(saved)])
        result = SimpleNamespace(returncode=status, stdout=stdout.getvalue(), stderr=stderr.getvalue())
        self.assert_rejected(result)
        self.assertEqual(saved.read_text(), "competing-file")
        self.assertEqual(list(self.output_dir.iterdir()), [])
        self.assertEqual(list(self.root.glob(".bynet-*")), [])


    def test_password_echo_warning_cancels_before_returning_a_credential(self):
        data = self.connection("reality")
        data.pop("uuid")
        config = self.config_file(data)
        def insecure_prompt(prompt):
            warnings.warn("Synthetic unavailable echo control", generator.getpass.GetPassWarning)
            return IDENT
        result, _, passwords = self.invoke_interactive(
            self.args(config, check="skip") + ["--interactive"], credentials=insecure_prompt)
        self.assert_rejected(result)
        self.assertEqual(passwords.call_count, 1)


if __name__ == "__main__":
    unittest.main()
