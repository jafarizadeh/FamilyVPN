"""Synthetic offline bundle/security contracts; never run Certbot or systemd."""
import configparser
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from scripts import bynet_certificate_bundle as bundle


def plan():
    return {"zone": "example.test", "dns_names": ["vpn.example.test", "portal.example.test"]}


def ini(text, section=None):
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read_string((f"[{section}]\n" if section else "") + text)
    return parser


class CertificatePlanTests(unittest.TestCase):
    def test_strict_schema_zone_membership_and_bounds(self):
        invalid = [None, [], {}, dict(plan(), credentials="SYNTHETIC_REJECTED_FIELD"),
                   dict(plan(), config_dir="/etc/letsencrypt")]
        invalid += [dict(plan(), zone=value) for value in (
            "com", "EXAMPLE.test", "example.test.", "exämple.test", "example..test", "*.example.test",
            "-zone.test", "zone-.test", "a" * 64 + ".test", "192.0.2.1", None, 1,
            "example.test\nPOST /domain/zone/*", "example.test;id", "$(id).test", "%n.test")]
        invalid += [dict(plan(), dns_names=value) for value in (
            [], ["example.test"] * 2, [f"n{i}.example.test" for i in range(5)], "vpn.example.test",
            ["notexample.test"], ["example.test.attacker.test"], ["vpn.other.test"], [None],
            ["*.example.test"], ["_acme-challenge.example.test"], ["vpn.example.test\n--deploy-hook=id"],
            ["a" * 64 + ".example.test"])]
        invalid += [dict(plan(), certbot_binary=value) for value in (
            "certbot", "/usr/bin/../bin/certbot", "/usr/bin/certbot;id", "/usr/bin/certbot\nExecStart=id",
            "/opt/%n/certbot", "/tmp/certbot", "/usr/bin//certbot", None, [])]
        for value in invalid:
            with self.subTest(case=invalid.index(value)), self.assertRaises(bundle.PlanError):
                bundle.render(value)
        bundle.render({"zone": "example.test", "dns_names": ["example.test"]})
        bundle.render({"zone": "example.test", "dns_names": [f"n{i}.example.test" for i in range(4)]})
        for binary in bundle.BINARIES:
            bundle.render(dict(plan(), certbot_binary=binary))

    def test_deterministic_and_does_not_mutate_plan(self):
        original = plan()
        snapshot = json.dumps(original)
        self.assertEqual(bundle.render(original), bundle.render(dict(original, dns_names=list(reversed(original["dns_names"])))))
        self.assertEqual(json.dumps(original), snapshot)

    def test_operator_commands_use_isolated_configuration(self):
        artifacts = bundle.render(plan())
        commands = [shlex.split(line) for line in artifacts["operator-steps.txt"].splitlines()
                    if line.startswith("/usr/bin/certbot ")]
        self.assertEqual(len(commands), 3)
        for index, command in enumerate(commands):
            environment = "staging" if index == 0 else "production"
            self.assertEqual(command[command.index("--config") + 1], bundle.config_path(environment))
            self.assertEqual(command[command.index("--cert-name") + 1], "bynet")
            self.assertIn("--no-directory-hooks", command)
            if index < 2:
                self.assertEqual(command[1], "certonly")
                names = [command[i + 1] for i, word in enumerate(command) if word == "--domain"]
                self.assertEqual(names, sorted(plan()["dns_names"]))
                self.assertIn("--agree-tos", command)
                self.assertIn("--register-unsafely-without-email", command)
            else:
                self.assertEqual(command[1], "renew")
                self.assertIn("--dry-run", command)
                self.assertEqual(command[command.index("--server") + 1], bundle.SERVERS["staging"])
        for environment in ("staging", "production"):
            config = ini(artifacts[f"certbot-{environment}.ini"], "certbot")["certbot"]
            for name in ("config", "work", "logs"):
                self.assertEqual(config[name + "-dir"], f"{bundle.BASE}/{name}/{environment}")
            self.assertEqual(config["server"], bundle.SERVERS[environment])
            self.assertEqual(config["authenticator"], "dns-ovh")
            self.assertEqual(config["dns-ovh-credentials"], bundle.CREDENTIALS)
            self.assertNotIn("deploy-hook", config)
        self.assertNotEqual(bundle.SERVERS["staging"], bundle.SERVERS["production"])

    def test_credential_template_and_zone_scopes_only(self):
        artifacts = bundle.render(plan())
        values = ini(artifacts["ovh.ini.template"], "credentials")["credentials"]
        self.assertEqual(dict(values), {
            "dns_ovh_endpoint": "ovh-eu", "dns_ovh_application_key": "REPLACE_LOCALLY_APPLICATION_KEY",
            "dns_ovh_application_secret": "REPLACE_LOCALLY_APPLICATION_SECRET",
            "dns_ovh_consumer_key": "REPLACE_LOCALLY_CONSUMER_KEY",
        })
        scopes = [line for line in artifacts["ovh-api-scopes.txt"].splitlines()
                  if line.startswith(("GET ", "PUT ", "POST ", "DELETE "))]
        self.assertEqual(scopes, ["GET /domain/zone/"] +
                         [verb + " /domain/zone/example.test/*" for verb in ("GET", "PUT", "POST", "DELETE")])
        self.assertIn("root:root mode 0600", artifacts["ovh.ini.template"])
        self.assertIn("separate from existing DynHost", artifacts["ovh.ini.template"])
        self.assertIn("root:root mode 0700", artifacts["operator-steps.txt"])

    def test_renewal_service_and_timer_have_no_deployment_actions(self):
        artifacts = bundle.render(plan())
        service = ini(artifacts["bynet-acme-renew.service"])["Service"]
        for key, value in {"User": "root", "Group": "root", "UMask": "0077", "Type": "oneshot",
                           "ProtectSystem": "strict", "ProtectHome": "yes", "NoNewPrivileges": "yes",
                           "ReadWritePaths": bundle.BASE, "ReadOnlyPaths": bundle.BASE + "/credentials",
                           "StateDirectoryMode": "0700", "CapabilityBoundingSet": "",
                           "StandardOutput": "null", "StandardError": "null"}.items():
            self.assertEqual(service[key], value)
        command = shlex.split(service["ExecStart"])
        self.assertEqual(command[:2], ["/usr/bin/certbot", "renew"])
        self.assertEqual(command[command.index("--config") + 1], bundle.config_path("production"))
        self.assertIn("--no-directory-hooks", command)
        self.assertNotIn("--dry-run", command)
        self.assertNotIn("ExecStartPost", service)
        self.assertNotIn("Restart", service)
        timer = ini(artifacts["bynet-acme-renew.timer"])
        self.assertEqual(timer["Timer"]["Unit"], "bynet-acme-renew.service")
        self.assertEqual(timer["Timer"]["OnCalendar"], "*-*-* 03,15:00:00")
        self.assertEqual(timer["Timer"]["Persistent"], "true")
        for text in artifacts.values():
            for forbidden in ("systemctl ", "--deploy-hook", "--pre-hook", "--post-hook", "--standalone", "/etc/letsencrypt"):
                self.assertNotIn(forbidden, text)


class CertificateBundleIOTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-cert-bundle-", dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        # Match the existing host-bundle test boundary: sandbox /tmp may have
        # a mapped owner. Simulate only its root ownership, never relax the
        # renderer's real ancestor checks or modify the shared directory.
        tmp_info = os.stat("/tmp")
        real_fstat = os.fstat

        def synthetic_tmp_owner(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (tmp_info.st_dev, tmp_info.st_ino):
                fields = list(info)
                fields[4] = 0
                return os.stat_result(fields)
            return info

        patcher = mock.patch.object(bundle.os, "fstat", side_effect=synthetic_tmp_owner)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = Path(self.temp.name)
        self.plan_path = self.root / "plan.json"
        self.plan_path.write_text(json.dumps(plan()))
        self.plan_path.chmod(0o600)

    def main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), \
             mock.patch("socket.socket", side_effect=AssertionError("No sockets")), \
             mock.patch("subprocess.Popen", side_effect=AssertionError("No external execution")):
            result = bundle.main(["--plan", str(self.plan_path), *args])
        return result, out.getvalue(), err.getvalue()

    def test_dry_run_only_names_paths_and_no_writes(self):
        before = list(self.root.iterdir())
        code, out, err = self.main("--dry-run")
        self.assertEqual((code, err), (0, ""))
        value = json.loads(out)
        self.assertEqual(set(value), {"zone", "dns_names", "artifacts", "planned_paths"})
        self.assertEqual(value["dns_names"], sorted(plan()["dns_names"]))
        self.assertEqual(list(self.root.iterdir()), before)
        self.assertNotIn("dns_ovh_application", out)
        self.assertNotIn("REPLACE_LOCALLY", out)

    def test_new_bundle_private_deterministic_and_no_overwrite(self):
        output = self.root / "bundle"
        old_umask = os.umask(0)
        try:
            code, _, err = self.main("--output", str(output))
        finally:
            os.umask(old_umask)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        expected = bundle.render(plan())
        self.assertEqual({p.name for p in output.iterdir()}, set(expected))
        for name, text in expected.items():
            path = output / name
            self.assertEqual(path.read_text(), text)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.stat().st_uid, os.geteuid())
        code, out, _ = self.main("--output", str(output))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual({p.name: p.read_text() for p in output.iterdir()}, expected)
        empty = self.root / "existing-empty"
        empty.mkdir(mode=0o700)
        self.assertEqual(self.main("--output", str(empty))[0], 2)

    def test_reject_unsafe_paths_permissions_and_links(self):
        for value in ("relative", str(self.root / "../escape"), str(self.root / "bad;name"), "/etc/bynet-bundle"):
            self.assertEqual(self.main("--output", value)[0], 2)
        self.plan_path.chmod(0o644)
        self.assertEqual(self.main("--dry-run")[0], 2)
        self.plan_path.chmod(0o600)
        link = self.root / "hardlink"
        os.link(self.plan_path, link)
        self.assertEqual(self.main("--dry-run")[0], 2)
        link.unlink()
        self.plan_path.rename(link)
        self.plan_path.symlink_to(link)
        self.assertEqual(self.main("--dry-run")[0], 2)

    def test_output_symlink_and_symlink_parent_rejected(self):
        existing = self.root / "existing"
        existing.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(existing, target_is_directory=True)
        self.assertEqual(self.main("--output", str(link))[0], 2)
        self.assertEqual(self.main("--output", str(link / "bundle"))[0], 2)
        existing.chmod(0o755)
        self.assertEqual(self.main("--output", str(existing / "bundle"))[0], 2)
        self.assertEqual(list(existing.iterdir()), [])

    def test_plan_input_size_duplicates_and_sanitized_errors(self):
        cases = [b'{"zone":"example.test","zone":"example.test","dns_names":["example.test"]}',
                 b'{"zone":"example.test","dns_names":NaN}', b"\xff", b"[" * 1100,
                 b" " * (bundle.MAX_PLAN_BYTES + 1),
                 b'{"private_value":"SYNTHETIC_REJECTED_FIELD"}']
        for raw in cases:
            self.plan_path.write_bytes(raw)
            code, out, err = self.main("--dry-run")
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(json.loads(err), {"error": "Cannot validate or render certificate artifacts."})

    def test_direct_script_entrypoint_help(self):
        script = Path(__file__).resolve().parents[1] / "scripts/bynet_certificate_bundle.py"
        result = subprocess.run([sys.executable, str(script), "--help"],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"--dry-run", result.stdout)


if __name__ == "__main__":
    unittest.main()
