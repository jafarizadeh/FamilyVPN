"""Incident receipt regression tests; synthetic state, no production data."""
import json
from pathlib import Path
import tempfile
import unittest

from backend.bynet import cycles, independent_renewal, recovery_history
from backend.bynet.state import Store


class IncidentRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.t = 1800000000.0
        self.store = Store.initialize(Path(self.temp.name), clock=lambda: self.t,
                                      monotonic=lambda: self.t)
        self.addCleanup(self.store.close)
        status, _ = self.store.create(dict(owner_label="Synthetic", label="Phone", platform="android",
            core_version="1.14.7", quota_bytes=1000, validity_seconds=1000,
            auto_renew_volume=True, auto_renew_time=True))
        self.identity = status["id"]
        epoch, _ = self.store.begin_epoch(self.identity)
        self.store.account(self.identity, epoch, 200, 300)
        self.t += 1
        self.store.close_epoch(self.identity, epoch, uncertain=True, reason="controller_lost")
        self.t += 2
        old = cycles._load(self.store, self.store.get(self.identity))
        row = self.store.get(self.identity)
        new = dict(old, base_reserved=500)
        self.receipt = dict(v=1, incident=recovery_history.INCIDENT, at=self.t,
            backup="20261211T001102609912Z-924fd7ee45cd45469853dc56adf5d640",
            reason="verified NTP after reboot; controller-lost counters remain uncertain; bounded replacement of current held headroom",
            grant_bytes=500, old_cycle=old, new_cycle=new,
            old_flags=dict(fault=1,time_fault=0,accounting_uncertain=1),
            old_cap=1000,new_cap=1500,measured_bytes=500,lifetime_reserved_bytes=500,
            original_expiry=self.store.expiry(row),old_revision=row["revision"])
        with self.store.transaction():
            self.store.db.execute("UPDATE devices SET quota_bytes=1500,fault=0,time_fault=0,revision=revision+1 WHERE id=?", (self.identity,))
            cycles._save(self.store,self.identity,new)
            audit=self.store.db.execute("INSERT INTO policy_audit(device_id,at,action,measured_before,quota_before,quota_after,reserved_before,reserved_after) VALUES (?,?,?,?,?,?,?,?)",
                (self.identity,self.t,"emergency_recovery_credit",500,1000,1500,500,500))
            self.receipt["audit_id"]=audit.lastrowid
            self.save_receipt()
        self.t += 1

    def save_receipt(self):
        self.store.db.execute("INSERT INTO meta(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (recovery_history.PREFIX+self.identity,json.dumps(self.receipt)))

    def plan(self):
        row=self.store.get(self.identity)
        return independent_renewal.plan(self.store,row,cycles._load(self.store,row),self.t)

    def test_receipt_restores_normal_grant_without_erasing_uncertainty(self):
        self.assertEqual(self.plan(),("current",(0,0)))
        self.t += 1
        epoch,_=self.store.begin_epoch(self.identity)
        self.store.account(self.identity,epoch,400,0)
        self.assertEqual(self.plan(),("due",(1,0)))
        before=self.store.get(self.identity)
        self.assertEqual(self.store.renew_due()["renewed"],1)
        after=self.store.get(self.identity)
        self.assertEqual(after,dict(before,quota_bytes=2500))
        self.assertEqual(after["accounting_uncertain"],1)
        self.assertEqual(self.store.renew_due()["renewed"],0)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM epochs WHERE uncertain=1 AND stop_reason='controller_lost'").fetchone()[0],1)

    def test_missing_receipt_fails_closed(self):
        self.store.db.execute("DELETE FROM meta WHERE key=?",(recovery_history.PREFIX+self.identity,))
        self.assertEqual(self.plan(),("accounting_hold",(0,0)))

    def test_mismatching_audit_fails_closed(self):
        self.receipt["audit_id"]+=1
        self.save_receipt()
        self.assertEqual(self.plan(),("accounting_hold",(0,0)))

    def test_modified_credit_fails_closed(self):
        self.receipt["grant_bytes"]+=1
        self.save_receipt()
        self.assertEqual(self.plan(),("accounting_hold",(0,0)))

    def test_new_controller_loss_is_not_covered(self):
        epoch,_=self.store.begin_epoch(self.identity)
        self.store.account(self.identity,epoch,20,0)
        self.store.close_epoch(self.identity,epoch,uncertain=True,reason="controller_lost")
        self.assertEqual(self.plan(),("fault_hold",(0,0)))
        # Even if the new fault were erroneously cleared, the old receipt
        # cannot validate a second unexplained closure.
        self.store.db.execute("UPDATE devices SET fault=0 WHERE id=?",(self.identity,))
        self.assertEqual(self.plan(),("accounting_hold",(0,0)))

    def test_time_fault_is_not_bypassed(self):
        self.store.db.execute("UPDATE devices SET time_fault=1 WHERE id=?",(self.identity,))
        self.assertEqual(self.plan(),("clock_hold",(0,0)))
