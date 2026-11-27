"""Synthetic tests; no device access or real deployment evidence."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from scripts import production_readiness as gate


def evidence(status="PASS"):
    return {"schema_version": gate.SCHEMA_VERSION,
            **{name: dict.fromkeys(fields, status)
               for name, fields in gate.FIELDS.items()}}


class ReadinessTests(unittest.TestCase):
    def invoke(self, raw, *options):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "evidence.json"
            p.write_bytes(raw if isinstance(raw, bytes) else raw.encode())
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = gate.main([str(p), *options])
            return rc, out.getvalue(), err.getvalue()

    def invalid(self, raw, *options):
        self.assertEqual(self.invoke(raw, *options), (2, "", gate.INVALID+"\n"))

    def test_exact_statuses_and_versions(self):
        for value in (True, False, None, 1, 0, [], {}, "pass", "PASS ", "UNKNOWN",
                      "PASS\nforged: PASS", "P\u0410SS"):
            data = evidence()
            data["android"]["two_way_audio"] = value
            with self.subTest(value=value):
                self.invalid(json.dumps(data), "--gate", "bounded_external_pilot")
        for value in (True, False, None, 0, 2, 1.0, "1", [], {}):
            data = evidence()
            data["schema_version"] = value
            self.invalid(json.dumps(data))

    def test_distinct_levels(self):
        d = evidence("NOT_TESTED")
        for name in ("common", "pilot"):
            d[name] = evidence()[name]
        self.assertEqual(gate.summarize(d), {
            "bounded_external_pilot": "PASS",
            "public_persistent_service": "NOT_TESTED",
            "full_family_acceptance": "NOT_TESTED"})
        self.assertEqual(self.invoke(json.dumps(d), "--gate", "bounded_external_pilot")[0], 0)
        self.assertEqual(self.invoke(json.dumps(d))[0], 1)
        d["persistent"] = evidence()["persistent"]
        self.assertEqual(self.invoke(json.dumps(d), "--gate", "public_persistent_service")[0], 0)
        self.assertEqual(self.invoke(json.dumps(d))[0], 1)
        d["ios"] = evidence()["ios"]
        self.assertEqual(self.invoke(json.dumps(d))[0], 1)
        d["android"] = evidence()["android"]
        self.assertEqual(self.invoke(json.dumps(d))[0], 0)

    def test_every_field_required_at_correct_levels(self):
        for group, fields in gate.FIELDS.items():
            for field in fields:
                for status in ("NOT_TESTED", "FAIL"):
                    d = evidence()
                    d[group][field] = status
                    result = gate.summarize(d)
                    for g, groups in gate.GATES.items():
                        with self.subTest(group=group, field=field, status=status, gate=g):
                            self.assertEqual(result[g], status if group in groups else "PASS")

    def test_failure_dominates_not_tested(self):
        d = evidence("NOT_TESTED")
        d["common"]["wan_change_containment"] = "FAIL"
        self.assertEqual(set(gate.summarize(d).values()), {"FAIL"})
        self.assertEqual(self.invoke(json.dumps(d))[0], 3)

    def test_missing_extra_and_wrong_object_type(self):
        for group, fields in gate.FIELDS.items():
            for operation in ("missing_group", "missing_field", "extra_field", "wrong_type"):
                d = evidence()
                if operation == "missing_group":
                    del d[group]
                elif operation == "missing_field":
                    del d[group][fields[0]]
                elif operation == "extra_field":
                    d[group]["secret-like-untrusted-marker"] = "PASS"
                else:
                    d[group] = ["PASS"]
                with self.subTest(group=group, operation=operation):
                    self.invalid(json.dumps(d), "--gate", "bounded_external_pilot")
        d = evidence()
        d["untrusted-extra"] = "PASS"
        self.invalid(json.dumps(d))
        self.invalid("[]")

    def test_duplicate_keys_at_root_and_nested_levels(self):
        raw = json.dumps(evidence())
        self.invalid(raw.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1'))
        self.invalid(raw.replace('"evidence_current": "PASS"',
                                 '"evidence_current": "FAIL", "evidence_current": "PASS"'))
        self.invalid(raw.replace('"two_way_video": "PASS"',
                                 '"two_way_video": "PASS", "two_way_video": "PASS"',1))

    def test_invalid_input_never_echoed(self):
        raw = json.dumps(evidence())
        for s in ("", " ", raw[:-1], raw+raw, raw+"unsafe-marker", "{bad marker",
                  raw.replace('"schema_version": 1','"schema_version": NaN'),
                  raw.replace('"schema_version": 1','"schema_version": Infinity'),
                  b"\xff\xfe", b" "* (gate.MAX_INPUT_BYTES+1),
                  "["*2000+"]"*2000):
            self.invalid(s)

    def test_output_order_and_gate_exit(self):
        d = evidence()
        d["android"]["two_way_video"] = "FAIL"
        raw = json.dumps(d)
        rc, output, error = self.invoke(raw, "--gate", "public_persistent_service")
        self.assertEqual(rc, 0)
        self.assertEqual(error, "")
        self.assertIn("full_family_acceptance: FAIL\n", output)
        self.assertTrue(output.endswith("gate: public_persistent_service\nresult: PASS\n"))
        self.assertEqual(self.invoke(raw)[0], 3)
        self.assertEqual(self.invoke(json.dumps(d, sort_keys=True),
                                     "--gate", "public_persistent_service"),(rc,output,error))

    def test_invalid_arguments_and_missing_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(gate.main([]), 2)
            self.assertEqual(gate.main(["x","--gate","unknown"]),2)
        self.assertEqual(out.getvalue(),"")
        self.assertNotIn("unknown",err.getvalue())
        with tempfile.TemporaryDirectory() as directory:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(gate.main([str(Path(directory)/"not-here")]),2)
            self.assertEqual((out.getvalue(),err.getvalue()),("",gate.INVALID+"\n"))


if __name__ == "__main__":
    unittest.main()
