"""Offline guard behavior: mocked state, checks and service stop only."""
import contextlib
import io
import ipaddress
import unittest
from unittest import mock

from scripts import guard_private_stage as guard
from scripts import install_stage_guard as installer

ADDR=ipaddress.IPv4Address("192.168.50.1")
LAN=ipaddress.IPv4Network("192.168.50.0/24")


def state(active="active", load="loaded"):
    return {"ActiveState":active, "LoadState":load, "MainPID":"0",
            "ControlPID":"0", "ControlGroup":""}


class GuardTests(unittest.TestCase):
    def setUp(self):
        for name in ("stage.service_state", "stage.stop_confirmed",
                     "stage.confirm_stopped", "policy.audit"):
            target, method = name.split(".")
            patcher = mock.patch.object(getattr(guard,target),method)
            setattr(self,method,patcher.start())
            self.addCleanup(patcher.stop)
        self.service_state.return_value=state()
        # Redirecting via enter/exit manually keeps the test output concise.
        self._out=contextlib.redirect_stdout(io.StringIO())
        self._err=contextlib.redirect_stderr(io.StringIO())
        self._out.__enter__(); self.addCleanup(self._out.__exit__,None,None,None)
        self._err.__enter__(); self.addCleanup(self._err.__exit__,None,None,None)

    def test_preflight_checks_firewall_without_requiring_started_stage(self):
        self.assertEqual(guard.preflight(ADDR,LAN),0)
        self.audit.assert_called_once_with(ADDR,LAN,require_stage_active=False)
        self.stop_confirmed.assert_not_called()

    def test_preflight_failure_blocks_start_without_mutation(self):
        self.audit.side_effect=RuntimeError("synthetic private detail")
        self.assertEqual(guard.preflight(ADDR,LAN),1)
        self.stop_confirmed.assert_not_called()

    def test_healthy_active_stage_is_untouched(self):
        self.assertEqual(guard.monitor(ADDR,LAN),0)
        self.audit.assert_called_once_with(ADDR,LAN)
        self.stop_confirmed.assert_not_called()

    def test_policy_mismatch_or_check_exception_stops_stage(self):
        for err in (guard.policy.AuditError("WAN changed"),TimeoutError("timeout"),
                    OSError("missing firewall")):
            with self.subTest(err=type(err).__name__):
                self.audit.side_effect=err
                self.stop_confirmed.reset_mock()
                self.assertEqual(guard.monitor(ADDR,LAN),1)
                self.stop_confirmed.assert_called_once_with(guard.stage.SERVICE)

    def test_unconfirmed_stop_is_distinct_failure(self):
        self.audit.side_effect=RuntimeError("bad policy")
        self.stop_confirmed.side_effect=RuntimeError("stop failed")
        self.assertEqual(guard.monitor(ADDR,LAN),2)

    def test_state_query_failure_also_attempts_stop(self):
        self.service_state.side_effect=RuntimeError("state unavailable")
        self.assertEqual(guard.monitor(ADDR,LAN),1)
        self.stop_confirmed.assert_called_once_with(guard.stage.SERVICE)
        self.audit.assert_not_called()

    def test_inactive_unit_is_not_restarted(self):
        self.service_state.return_value=state("inactive")
        self.assertEqual(guard.monitor(ADDR,LAN),0)
        self.confirm_stopped.assert_called_once()
        self.audit.assert_not_called()
        self.stop_confirmed.assert_not_called()

    def test_transitions_are_skipped_not_restarted(self):
        for active in ("activating","deactivating"):
            self.service_state.return_value=state(active)
            self.assertEqual(guard.monitor(ADDR,LAN),0)
        self.audit.assert_not_called()
        self.stop_confirmed.assert_not_called()

    def test_invalid_root_or_input_never_operates_on_stage(self):
        with mock.patch.object(guard.os,"geteuid",return_value=1000):
            self.assertEqual(guard.main(["monitor","--listen",str(ADDR),"--lan",str(LAN)]),2)
        self.service_state.assert_not_called()
        self.audit.assert_not_called()
        self.stop_confirmed.assert_not_called()


class InstallerRenderingTests(unittest.TestCase):
    def test_only_named_units_and_private_stage_dropin(self):
        units=installer.unit_text(ADDR,LAN)
        self.assertEqual(set(units),{installer.UNITS/installer.SERVICE,
                                    installer.UNITS/installer.TIMER,installer.DROP})
        self.assertIn(" monitor ",units[installer.UNITS/installer.SERVICE])
        self.assertIn("ExecStartPre=+",units[installer.DROP])
        self.assertIn(" preflight ",units[installer.DROP])
        self.assertIn("OnUnitInactiveSec=30s",units[installer.UNITS/installer.TIMER])
        for text in units.values():
            self.assertNotIn("[Install]",text)
            self.assertNotIn("Restart=",text)
    def test_invalid_render_input_cannot_become_unit_argument(self):
        for listen in ("0.0.0.0","192.168.50.1\nExecStart=/bin/false"):
            with self.assertRaises(ValueError):
                installer.unit_text(listen,LAN)


if __name__ == "__main__":
    unittest.main()
