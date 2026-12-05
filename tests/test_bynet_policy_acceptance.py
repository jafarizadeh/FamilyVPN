"""Operator-facing policy regressions over the real HTTP handler and a disposable store."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

import test_bynet_http as wire
from backend.bynet import private
from backend.bynet.errors import Error
from backend.bynet.state import Store


DEVICES = "/v1/admin/devices"
START = 1_800_000_000


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class PolicyAcceptance(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bynet-policy-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.wall = START
        self.monotonic = 100
        self.clocks = {"clock": lambda: self.wall, "monotonic": lambda: self.monotonic}
        self.store = Store.initialize(self.root, **self.clocks)
        self.addCleanup(lambda: self.store.close())
        self.admin = private.read(self.root / "admin.token").strip()
        # Reuse the repository's in-memory wire client. No TCP listener or runtime.
        self.http = wire.HTTPTests()
        self.http.server = SimpleNamespace(store=self.store, settings=None, server_port=8787)

    def call(self, method, path, expected, *, token=None, data=None):
        code, _, raw = self.http.request(method, path, self.admin if token is None else token, data)
        self.assertEqual(code, expected, "Unexpected HTTP status")
        return json.loads(raw)

    def enroll(self, expected=201, **changes):
        request = {"owner_label": "Test household", "label": "Fixture handset",
                   "platform": "android", "core_version": "1.12.0", "validity_seconds": 60}
        request.update(changes)
        return self.call("POST", DEVICES, expected, data=request)

    def change(self, issued, action, data=None, expected=200):
        path = DEVICES + "/" + issued["device"]["id"] + "/" + action
        return self.call("POST", path, expected, data={} if data is None else data)

    def status(self, issued):
        return self.call("GET", "/v1/client/status", 200, token=issued["client_token"])

    def activate(self, issued):
        device_id = issued["device"]["id"]
        epoch, _ = self.store.begin_epoch(device_id)
        self.store.account(device_id, epoch, 11, 4)
        self.store.close_epoch(device_id, epoch)

    def test_phone_core_1_14_7_registration(self):
        for platform in ("android", "ios"):
            with self.subTest(platform=platform):
                issued = self.enroll(platform=platform, core_version="1.14.7")
                status = self.status(issued)
                self.assertEqual((status["platform"], status["core_version"]), (platform, "1.14.7"))
                self.assertIsNone(status["activated_at"], "Registration must not start validity")

    def test_replacement_at_capacity_keeps_old_identity_revoked(self):
        household = [self.enroll(label=f"Fixture {n}") for n in range(20)]
        self.enroll(expected=409)
        retired = household[0]
        self.change(retired, "revoke")
        # No worker was ever started for the retired device. Recycling this
        # capacity cannot require terminating another household member's session.
        replacement = self.enroll(label="Replacement")
        self.assertTrue(retired["device"]["id"] != replacement["device"]["id"], "Identity reused")
        self.assertTrue(retired["client_token"] != replacement["client_token"], "Device key reused")
        old_id, new_id = retired["device"]["id"], replacement["device"]["id"]
        self.assertTrue(self.store.get(old_id)["transport_id"] != self.store.get(new_id)["transport_id"],
                        "Cached transport credential was reused")
        retired_status = self.call("GET", DEVICES + "/" + old_id, 200)
        self.assertEqual(retired_status["status"], "revoked")
        self.change(retired, "enable", expected=409)
        code, _, body = self.http.request("GET", "/v1/client/status", retired["client_token"])
        self.assertIn(code, (200, 401, 403))
        if code == 200:
            old_status = json.loads(body)
            self.assertTrue(old_status["id"] == old_id and old_status["status"] == "revoked",
                            "Old key acquired access to a different device")
        code, _, _ = self.http.request("GET", "/v1/client/profile", retired["client_token"])
        self.assertIn(code, (401, 403))
        active = {d["id"] for d in self.call("GET", DEVICES, 200)["devices"] if d["status"] == "active"}
        self.assertTrue(active == {item["device"]["id"] for item in household[1:] + [replacement]},
                        "Replacing one retired registration affected another device")
        self.enroll(expected=409)

    def prepare_deadline(self):
        issued = self.enroll(validity_seconds=10)
        self.activate(issued)
        self.wall += 9
        self.monotonic += 9
        status = self.status(issued)
        self.assertEqual((status["status"], status["expires_at"]), ("active", utc(START + 10)))
        return issued

    def assert_no_readmission(self, issued):
        device_id = issued["device"]["id"]
        # A conservative denial on uncertain time is also acceptable.
        with self.assertRaises(Error, msg="Time-limited device was admitted after its deadline"):
            self.store.begin_epoch(device_id)
        code, _, raw = self.http.request("GET", "/v1/client/status", issued["client_token"])
        self.assertIn(code, (200, 503))
        if code == 200:
            status = json.loads(raw)
            self.assertEqual(status["expires_at"], utc(START + 10))
            self.assertFalse(status["online"])

    def test_rollback_cannot_extend_a_running_validity_clock(self):
        issued = self.prepare_deadline()
        self.wall -= 3600
        self.monotonic += 2
        self.assert_no_readmission(issued)

    def test_restart_below_wall_high_water_cannot_restore_spent_validity(self):
        issued = self.prepare_deadline()
        self.store.close()
        # The monotonic clock continues on this synthetic boot. The controller
        # is stopped for 30 s, past a deadline that had only one second left.
        self.monotonic += 30
        self.wall -= 3600
        self.store = Store(self.root, **self.clocks)
        self.http.server.store = self.store
        self.assert_no_readmission(issued)

    def test_public_status_exposes_configured_cap_separately_from_effective_deadline(self):
        for cap in (None, utc(START + 300)):
            with self.subTest(has_absolute_cap=cap is not None):
                issued = self.enroll(expires_at=cap)
                self.activate(issued)
                for status in (self.status(issued), self.call("GET", DEVICES + "/" + issued["device"]["id"], 200)):
                    self.assertEqual(status["expires_at"], utc(START + 60))
                    self.assertTrue("absolute_expires_at" in status, "Missing configured absolute expiry")
                    self.assertEqual(status["absolute_expires_at"], cap)

    def test_renew_omissions_preserve_absolute_policy_and_activation(self):
        for cap in (None, utc(START + 300)):
            with self.subTest(has_absolute_cap=cap is not None):
                issued = self.enroll(expires_at=cap)
                self.activate(issued)
                first = self.status(issued)
                self.assertEqual(first["expires_at"], utc(START + 60))
                self.change(issued, "renew", {"reset_usage": False})
                # Extending past the former duration reveals any accidental
                # conversion of that effective deadline into an absolute cap.
                self.change(issued, "renew", {"validity_seconds": 600})
                status = self.status(issued)
                self.assertEqual(status["expires_at"], cap or utc(START + 600))
                self.assertEqual(status["activated_at"], first["activated_at"])
                self.assertEqual(status["used_bytes"], 15)


if __name__ == "__main__":
    unittest.main()
