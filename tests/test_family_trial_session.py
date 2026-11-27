"""Synthetic-only authorization, expiry and durable consumption tests."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import family_trial_session as session
from scripts import prepare_external_pilot as pilot

NOW=2000000000
DIGEST="a"*64


class SessionTests(unittest.TestCase):
    def test_exact_record_and_admission_deadline(self):
        r=session.create_record(DIGEST,NOW)
        self.assertEqual(session.validate_record(r,DIGEST,NOW,admission=True),NOW+7200)
        self.assertEqual(session.validate_record(r,DIGEST,NOW+7199),NOW+7200)
        for t in (NOW-1,NOW+7200,NOW+7201):
            with self.assertRaises(RuntimeError):session.validate_record(r,DIGEST,t)
        with self.assertRaises(RuntimeError):
            session.validate_record(r,DIGEST,NOW+7200-session.MIN_ADMISSION_REMAINING+1,admission=True)
    def test_invalid_or_changed_material_rejected(self):
        for change in ({"version":True},{"issued_unix":True},{"expires_unix":NOW+7201},
                       {"expires_unix":NOW+1},{"fingerprint":"b"*64},{"extra":1}):
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                session.validate_record(dict(session.create_record(DIGEST,NOW),**change),DIGEST,NOW)
        for lifetime in (0,7201,True,100):
            with self.assertRaises(RuntimeError):session.create_record(DIGEST,NOW,lifetime=lifetime)
    def test_duplicate_json_rejected(self):
        with mock.patch.object(pilot,"protected",return_value=b'{"version":1,"version":1}'):
            with self.assertRaises(RuntimeError):session.read_json(Path("synthetic.json"))
    def test_fingerprint_binds_each_file_and_units(self):
        p=Path("/synthetic/lab");u=Path("/synthetic/units")
        with mock.patch.object(pilot,"protected",side_effect=lambda path,mode: path.name.encode()):
            first=session.fingerprint(p,u)
        for name,_ in session.MATERIALS+((pilot.SERVICE,0o644),(pilot.FIREWALL,0o644)):
            with mock.patch.object(pilot,"protected",side_effect=lambda path,mode:
                                   b"changed" if path.name==name else path.name.encode()):
                self.assertNotEqual(first,session.fingerprint(p,u))
    def test_consumption_exclusive_and_not_reused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);units=root/"units"
            (root/"session.json").write_text(json.dumps(session.create_record(DIGEST,NOW)))
            with mock.patch.object(session,"fingerprint",return_value=DIGEST), \
                 mock.patch.object(session.time,"time",return_value=NOW), \
                 mock.patch.object(pilot,"protected",side_effect=lambda p,m:p.read_bytes()):
                session.claim(root,units)
                self.assertEqual((root/"consumed").read_bytes(),session.CONSUMED)
                self.assertEqual((root/"consumed").stat().st_mode&0o777,0o600)
                self.assertEqual(session.verify(root,units),NOW+7200)
                with self.assertRaises(RuntimeError):session.claim(root,units)
    def test_incomplete_or_symlink_consumption_refuses_reuse(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);units=root/"units"
            (root/"session.json").write_text(json.dumps(session.create_record(DIGEST,NOW)))
            with mock.patch.object(session,"fingerprint",return_value=DIGEST), \
                 mock.patch.object(session.time,"time",return_value=NOW), \
                 mock.patch.object(pilot,"protected",side_effect=lambda p,m:p.read_bytes()):
                with mock.patch.object(session.os,"write",return_value=0):
                    with self.assertRaises(RuntimeError):session.claim(root,units)
                self.assertTrue((root/"consumed").exists())
                with self.assertRaises(RuntimeError):session.claim(root,units)
                (root/"consumed").unlink()
                (root/"consumed").symlink_to(root/"absent")
                with self.assertRaises(OSError):session.claim(root,units)

if __name__=="__main__":unittest.main()
