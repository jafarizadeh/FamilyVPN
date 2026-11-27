"""Offline synthetic client registry and planning tests."""
import copy
import unittest
from scripts import enroll_mobile_lab as enroll

OWNER = "00000000-0000-4000-8000-000000000001"
ANDROID = "00000000-0000-4000-8000-000000000002"
IOS = "00000000-0000-4000-8000-000000000003"

def baseline():
    return {"inbounds": [{"protocol": "vless", "settings": {"clients": [{"id":OWNER}],
            "decryption":"none"}, "listen":"192.168.50.1"}], "routing":{"rules":[]}}

class EnrollmentTests(unittest.TestCase):
    def test_two_independent_enrollments_preserve_owner_and_policy(self):
        config=baseline(); original=copy.deepcopy(config)
        a, ra=enroll.plan(config,{},OWNER,"enroll","owner-android",ANDROID)
        b, rb=enroll.plan(a,ra,OWNER,"enroll","owner-ios",IOS)
        self.assertEqual(config,original)
        self.assertEqual(set(enroll.client_ids(b)),{OWNER,ANDROID,IOS})
        self.assertEqual(rb,{"owner-android":ANDROID,"owner-ios":IOS})
        b["inbounds"][0]["settings"]["clients"]=[{"id":OWNER}]
        self.assertEqual(b,original)

    def test_revoke_only_one(self):
        a,ra=enroll.plan(baseline(),{},OWNER,"enroll","owner-android",ANDROID)
        b,rb=enroll.plan(a,ra,OWNER,"enroll","owner-ios",IOS)
        c,rc=enroll.plan(b,rb,OWNER,"revoke","owner-android")
        self.assertEqual(set(enroll.client_ids(c)),{OWNER,IOS})
        self.assertEqual(rc,{"owner-ios":IOS})

    def test_duplicate_label_and_identifier_rejected(self):
        a,ra=enroll.plan(baseline(),{},OWNER,"enroll","owner-android",ANDROID)
        for label,value in (("owner-android",IOS),("owner-ios",ANDROID),("owner-ios",OWNER)):
            with self.assertRaises(ValueError):
                enroll.plan(a,ra,OWNER,"enroll",label,value)

    def test_unregistered_or_mismatched_server_rejected(self):
        for r in ({"owner-android":ANDROID},{"unknown":ANDROID},{"owner-android":OWNER}):
            with self.assertRaises(ValueError):
                enroll.plan(baseline(),r,OWNER,"enroll","owner-ios",IOS)

    def test_unknown_label_action_and_invalid_uuid_rejected(self):
        for op,label,value in (("unknown","owner-ios",IOS),("enroll","../test",IOS),
                               ("enroll","owner-ios","secret"),("revoke","owner-ios",None)):
            with self.assertRaises(ValueError):
                enroll.plan(baseline(),{},OWNER,op,label,value)

    def test_duplicate_or_noncanonical_clients_rejected(self):
        for clients in ([{"id":OWNER},{"id":OWNER}],[{"id":"invalid"}],
                        [{"id":OWNER,"extra":True}], None):
            c=baseline()
            c["inbounds"][0]["settings"]["clients"]=clients
            with self.assertRaises(ValueError):
                enroll.client_ids(c)

if __name__ == "__main__":
    unittest.main()
