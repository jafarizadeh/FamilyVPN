import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts import validate_evidence as validator


def evidence(status="PASS"):
    values = lambda keys: dict.fromkeys(keys, status)
    return {"schema_version": 1, "common": values(validator.COMMON), "transports": {
        name: {"local": values(validator.LOCAL), "external": values(validator.EXTERNAL)}
        for name in validator.TRANSPORTS}}


class EvidenceTests(unittest.TestCase):
    def run_cli(self, raw):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            path.write_text(raw, encoding="utf-8")
            output, error = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                code = validator.main([str(path)])
            return code, output.getvalue(), error.getvalue()

    def test_all_pass_and_deterministic_order(self):
        raw = json.dumps(evidence())
        first = self.run_cli(raw)
        self.assertEqual(first, self.run_cli(raw))
        self.assertEqual(first[0], 0)
        self.assertIn("external.pi_alternative.two_way_video: PASS", first[1])
        self.assertTrue(first[1].endswith("overall: PASS\n"))

    def test_not_tested_and_failure_are_distinct(self):
        data = evidence("NOT_TESTED")
        data["transports"]["gateway_wireguard"]["local"]["authenticated_client"] = "PASS"
        code, output, _ = self.run_cli(json.dumps(data))
        self.assertEqual(code, 1)
        self.assertIn("overall: NOT_TESTED", output)
        self.assertIn("external.gateway_wireguard.two_way_audio: NOT_TESTED", output)
        data["common"]["restore_proven"] = "FAIL"
        self.assertIn("overall: FAIL", self.run_cli(json.dumps(data))[1])

    def test_invalid_shapes_and_values_fail_closed(self):
        cases = []
        for change in (lambda d: d.pop("common"),
                       lambda d: d.update(extra="secret-marker"),
                       lambda d: d["common"].update(restore_proven=True),
                       lambda d: d["common"].update(restore_proven="pass"),
                       lambda d: d.update(schema_version=True),
                       lambda d: d["transports"].pop("pi_alternative")):
            data = copy.deepcopy(evidence())
            change(data)
            cases.append(json.dumps(data))
        cases.extend(('{"schema_version":1,"schema_version":1}', '{bad secret-marker', 'NaN'))
        for raw in cases:
            with self.subTest(raw=raw):
                code, output, error = self.run_cli(raw)
                self.assertEqual(code, 2)
                self.assertEqual(output, "")
                self.assertNotIn("secret-marker", error)

    def test_example_is_untested(self):
        example = Path(__file__).resolve().parents[1] / "examples" / "sanitized-evidence.json"
        code, output, _ = self.run_cli(example.read_text(encoding="utf-8"))
        self.assertEqual(code, 1)
        self.assertIn("overall: NOT_TESTED", output)


if __name__ == "__main__":
    unittest.main()
