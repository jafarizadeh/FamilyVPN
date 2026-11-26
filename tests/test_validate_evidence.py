import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import validate_evidence as validator

ROOT = Path(__file__).resolve().parents[1]
INVALID = "INVALID: evidence could not be validated\n"
MARKER = "synthetic-marker\x1b[31m\ninjected: PASS"


def evidence(status="PASS"):
    return {"schema_version": 2, "common": dict.fromkeys(validator.COMMON, status),
            "transports": {
                name: {"local": dict.fromkeys(validator.LOCAL, status),
                       "external": {platform: dict.fromkeys(validator.EXTERNAL, status)
                                    for platform in validator.PLATFORMS}}
                for name in validator.TRANSPORTS}}


class EvidenceTests(unittest.TestCase):
    def invoke(self, argv):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = validator.main(argv)
        return code, output.getvalue(), error.getvalue()

    def run_cli(self, raw, *options):
        with tempfile.TemporaryDirectory(prefix="evidence-test-", dir=ROOT) as directory:
            path = Path(directory) / "synthetic-marker.json"
            path.write_bytes(raw.encode("utf-8") if isinstance(raw, str) else raw)
            return self.invoke([str(path), *options])

    def assert_invalid(self, raw, *options):
        self.assertEqual(self.run_cli(raw, *options), (2, "", INVALID))

    def test_all_pass_and_order_independent_of_input(self):
        def reverse(value):
            if isinstance(value, dict):
                return {key: reverse(child) for key, child in reversed(list(value.items()))}
            return value

        first = self.run_cli(json.dumps(evidence()))
        self.assertEqual(first, self.run_cli(json.dumps(reverse(evidence()))))
        self.assertEqual(first[0], 0)
        self.assertEqual(first[2], "")
        self.assertNotIn("synthetic-marker", first[1])
        self.assertTrue(first[1].startswith("common.backups_inspected: PASS\n"))
        self.assertIn("external.pi_alternative.ios.two_way_video: PASS\n", first[1])
        self.assertIn("external.pi_alternative.android.two_way_video: PASS\n", first[1])
        self.assertTrue(first[1].endswith("final_all_three: PASS\ngate: final_all_three\nresult: PASS\n"))

    def test_local_readiness_does_not_establish_candidate_readiness(self):
        data = evidence()
        for transport in data["transports"].values():
            for phone in transport["external"].values():
                phone.update(dict.fromkeys(validator.EXTERNAL, "NOT_TESTED"))
        for options in ((), ("--candidate", "gateway_wireguard")):
            code, output, _ = self.run_cli(json.dumps(data), *options)
            self.assertEqual(code, 1)
            self.assertIn("local_readiness.gateway_wireguard: PASS\n", output)
            self.assertIn("candidate_readiness.gateway_wireguard: NOT_TESTED\n", output)
            self.assertIn("final_all_three: NOT_TESTED\n", output)

    def test_one_candidate_is_distinct_from_all_three(self):
        data = evidence("NOT_TESTED")
        data["common"] = evidence()["common"]
        data["transports"]["gateway_wireguard"] = evidence()["transports"]["gateway_wireguard"]
        for other_status, final_code in (("NOT_TESTED", 1), ("FAIL", 3)):
            with self.subTest(other_status=other_status):
                data["transports"]["pi_alternative"]["local"]["ipv6_isolation"] = other_status
                raw = json.dumps(data)
                default = self.run_cli(raw)
                chosen = self.run_cli(raw, "--candidate", "gateway_wireguard")
                self.assertEqual(default[0], final_code)
                self.assertEqual(chosen[0], 0)
                self.assertIn("candidate_readiness.gateway_wireguard: PASS\n", chosen[1])
                self.assertIn(f"final_all_three: {other_status}\n", chosen[1])
                self.assertTrue(chosen[1].endswith(
                    "gate: candidate_readiness.gateway_wireguard\nresult: PASS\n"))

    def test_each_gate_uses_all_its_required_observations(self):
        # Exercise every safety and phone observation; FAIL dominates an untested peer.
        for transport in validator.TRANSPORTS:
            paths = [("common", key) for key in validator.COMMON]
            paths += [("transports", transport, "local", key) for key in validator.LOCAL]
            paths += [("transports", transport, "external", platform, key)
                      for platform in validator.PLATFORMS for key in validator.EXTERNAL]
            for path in paths:
                for status, expected in (("NOT_TESTED", 1), ("FAIL", 3)):
                    with self.subTest(transport=transport, path=path, status=status):
                        data = evidence()
                        if status == "FAIL":
                            data["transports"][transport]["external"]["android"]["reconnection"] = "NOT_TESTED"
                        target = data
                        for key in path[:-1]:
                            target = target[key]
                        target[path[-1]] = status
                        raw = json.dumps(data)
                        self.assertEqual(self.run_cli(raw)[0], expected)
                        code, output, error = self.run_cli(raw, "--candidate", transport)
                        self.assertEqual(code, expected)
                        self.assertTrue(output.endswith(f"result: {status}\n"))
                        self.assertEqual(error, "")

    def test_shared_failure_blocks_every_candidate(self):
        data = evidence()
        data["common"]["restore_proven"] = "FAIL"
        for transport in validator.TRANSPORTS:
            code, output, _ = self.run_cli(json.dumps(data), "--candidate", transport)
            self.assertEqual(code, 3)
            self.assertIn(f"local_readiness.{transport}: FAIL\n", output)
            self.assertIn(f"candidate_readiness.{transport}: FAIL\n", output)

    def test_v1_is_explicitly_rejected_without_inferred_phone_results(self):
        for status in validator.STATUSES:
            data = evidence(status)
            data["schema_version"] = 1
            for transport in data["transports"].values():
                transport["external"] = transport["external"]["ios"]
            self.assert_invalid(json.dumps(data))
            self.assert_invalid(json.dumps(data), "--candidate", "gateway_wireguard")
            data["schema_version"] = 2  # Changing the version alone is insufficient.
            self.assert_invalid(json.dumps(data))

    def test_exact_fields_at_every_object_level(self):
        paths = [(), ("common",), ("transports",)]
        for transport in validator.TRANSPORTS:
            base = ("transports", transport)
            paths += [base, (*base, "local"), (*base, "external")]
            paths += [(*base, "external", platform) for platform in validator.PLATFORMS]
        for path in paths:
            for operation in ("missing", "extra", "wrong_type"):
                with self.subTest(path=path, operation=operation):
                    data = evidence()
                    target = data
                    for key in path:
                        target = target[key]
                    if operation == "missing":
                        target.pop(next(iter(target)))
                    elif operation == "extra":
                        target[MARKER] = MARKER
                    elif path:
                        parent = data
                        for key in path[:-1]:
                            parent = parent[key]
                        parent[path[-1]] = []
                    else:
                        data = []
                    # Even an unselected transport must validate before any output.
                    self.assert_invalid(json.dumps(data), "--candidate", "gateway_wireguard")

    def test_invalid_statuses_and_versions(self):
        bad_statuses = [True, False, None, 0, 1, 2.0, [], {}, "", "pass", "PASS ",
                        "UNKNOWN", "P\u0410SS", MARKER]
        for value in bad_statuses:
            for path in (("common", "backups_inspected"),
                         ("transports", "pi_alternative", "local", "ipv4_isolation"),
                         ("transports", "pi_alternative", "external", "android", "home_lan_rejected")):
                data = evidence()
                target = data
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.subTest(value=value, path=path):
                    self.assert_invalid(json.dumps(data))
        for version in (True, False, None, 0, 1, 3, 2.0, "2", [], {}):
            data = evidence()
            data["schema_version"] = version
            with self.subTest(version=version):
                self.assert_invalid(json.dumps(data))

    def test_malformed_json_and_encodings_are_sanitized(self):
        raw = json.dumps(evidence())
        cases = ["", " ", "{bad " + MARKER, raw[:-1], raw + raw, raw + MARKER,
                 raw.replace('"schema_version": 2', '"schema_version": 2, "schema_version": 2'),
                 raw.replace('"backups_inspected": "PASS"',
                             '"backups_inspected": "PASS", "backups_inspected": "FAIL"'),
                 raw.replace('"home_lan_rejected": "PASS"',
                             '"home_lan_rejected": "PASS", "home_lan_rejected": "PASS"'),
                 raw.replace('"home_lan_rejected": "PASS"',
                             '"home_lan_rejected": "PASS", "home_lan_\\u0072ejected": "FAIL"'),
                 raw.replace('"home_lan_rejected"', '"home_lan_rejected",'),
                 raw.replace('"PASS"', '"PASS\x00"', 1),
                 b"\xffsynthetic-marker", raw.encode("utf-16"), raw.encode("utf-8-sig")]
        cases += [raw.replace('"schema_version": 2', '"schema_version": ' + value)
                  for value in ("NaN", "Infinity", "-Infinity", "1e999")]
        for index, value in enumerate(cases):
            with self.subTest(case=index):
                self.assert_invalid(value)

    def test_excessive_input_and_deep_nesting(self):
        raw = json.dumps(evidence()).encode("utf-8")
        at_limit = raw + b" " * (validator.MAX_INPUT_BYTES - len(raw))
        self.assertEqual(self.run_cli(at_limit)[0], 0)
        self.assert_invalid(at_limit + b" ")
        self.assert_invalid(b"x" * (validator.MAX_INPUT_BYTES + 1))
        self.assert_invalid("[" * 2000 + "0" + "]" * 2000)
        with mock.patch.object(Path, "open") as opened:
            opened.return_value.__enter__.return_value.read.return_value = at_limit + b" "
            self.assertEqual(self.invoke(["synthetic-marker.json"]), (2, "", INVALID))
            opened.return_value.__enter__.return_value.read.assert_called_once_with(
                validator.MAX_INPUT_BYTES + 1)

    def test_file_errors_do_not_echo_paths_or_exception_details(self):
        for error in (FileNotFoundError(MARKER), PermissionError(MARKER),
                      IsADirectoryError(MARKER), OSError(MARKER)):
            with mock.patch.object(Path, "open", side_effect=error):
                self.assertEqual(self.invoke([MARKER]), (2, "", INVALID))
        self.assertEqual(self.invoke(["synthetic\x00marker"]), (2, "", INVALID))

    def test_bad_arguments_do_not_echo_or_open_inputs(self):
        cases = [[], [MARKER, MARKER], [MARKER, "--candidate"],
                 [MARKER, "--candidate", MARKER], [MARKER, "--unknown", "pi_alternative"],
                 [MARKER, "--candidate", "ios"], [MARKER] * 4]
        for argv in cases:
            with self.subTest(argv=argv), mock.patch.object(Path, "open") as opened:
                code, output, error = self.invoke(argv)
                self.assertEqual(code, 2)
                self.assertEqual(output, "")
                self.assertEqual(error, "Usage: python3 scripts/validate_evidence.py "
                                 "SANITIZED_EVIDENCE.json [--candidate TRANSPORT]\n")
                opened.assert_not_called()

    def test_example_has_no_observed_passes(self):
        raw = (ROOT / "examples" / "sanitized-evidence.json").read_bytes()
        code, output, error = self.run_cli(raw)
        self.assertEqual(code, 1)
        self.assertEqual(error, "")
        self.assertNotIn(": PASS", output)
        self.assertNotIn(": FAIL", output)
        self.assertIn("final_all_three: NOT_TESTED\n", output)


if __name__ == "__main__":
    unittest.main()
