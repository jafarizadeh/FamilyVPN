"""Status decoration must not misclassify current faults as historical."""
import unittest
from test_bynet_incident_recovery import IncidentRecoveryTests
from backend.bynet import recovery_history


class AccountingNoticeTests(IncidentRecoveryTests):
    def ready(self):
        epoch, _ = self.store.begin_epoch(self.identity)
        self.store.account(self.identity, epoch, 11, 23)
        self.store.acknowledge(self.identity, self.t + 7, "a"*64)
        return epoch

    def test_notice_is_read_only_and_requires_ready_worker(self):
        self.assertFalse(self.store.status(self.identity)["accounting_historical_only"])
        self.ready()
        before = self.store.get(self.identity)
        self.assertTrue(self.store.status(self.identity)["accounting_historical_only"])
        self.assertTrue(self.store.status(self.identity)["accounting_uncertain"])
        self.assertEqual(self.store.get(self.identity), before)
        self.t += 8
        self.assertFalse(self.store.status(self.identity)["accounting_historical_only"])

    def test_new_clock_or_accounting_fault_is_not_historical(self):
        self.ready()
        self.store.db.execute("UPDATE devices SET time_fault=1 WHERE id=?", (self.identity,))
        self.assertFalse(self.store.status(self.identity)["accounting_historical_only"])
        self.store.db.execute("UPDATE devices SET time_fault=0,fault=1 WHERE id=?", (self.identity,))
        self.assertFalse(self.store.status(self.identity)["accounting_historical_only"])

    def test_corrupt_or_missing_receipt_stays_warning(self):
        self.ready()
        self.receipt["grant_bytes"] += 1
        self.save_receipt()
        self.assertFalse(self.store.status(self.identity)["accounting_historical_only"])
        self.store.db.execute("DELETE FROM meta WHERE key=?", (recovery_history.PREFIX+self.identity,))
        self.assertFalse(self.store.status(self.identity)["accounting_historical_only"])

    def test_fresh_uncertain_epoch_stays_warning(self):
        epoch = self.ready()
        self.store.close_epoch(self.identity, epoch, uncertain=True, reason="controller_lost")
        self.assertFalse(self.store.status(self.identity)["accounting_historical_only"])
