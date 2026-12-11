"""Verify that incident-specific proof permits only new measured deltas."""
import json
from test_bynet_activity_history import ActivityHistoryTests, DEVICE, EPOCH, SECOND
from scripts import bynet_activity_history as history


class RecoveryObserverTests(ActivityHistoryTests):
    def incident(self):
        for name, kind in (("reserved_bytes", "INTEGER DEFAULT 0"),):
            self.edit("ALTER TABLE devices ADD COLUMN " + name + " " + kind)
        for name, kind in (("started_at", "REAL"), ("sampled_at", "REAL"),
                           ("closed_at", "REAL"), ("stop_reason", "TEXT")):
            self.edit("ALTER TABLE epochs ADD COLUMN " + name + " " + kind)
        self.edit("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.edit("CREATE TABLE policy_audit (id INTEGER PRIMARY KEY, device_id TEXT, at REAL, action TEXT, measured_before INTEGER, quota_before INTEGER, quota_after INTEGER, reserved_before INTEGER, reserved_after INTEGER)")
        self.tick()
        self.edit("UPDATE epochs SET closed=1,uncertain=1,started_at=900,sampled_at=1005,closed_at=1006,stop_reason='controller_lost'")
        self.edit("UPDATE devices SET accounting_uncertain=1,fault=0,time_fault=0,revision=2,runtime_revision=2,used_bytes=300,reserved_bytes=700")
        self.edit("INSERT INTO epochs(id,device_id,up,down,closed,uncertain,started_at,sampled_at) VALUES (?,?,0,0,0,0,1011,1011)", (SECOND, DEVICE))
        old = dict(v=3,mode="independent",base_used=0,base_reserved=0,base_up=0,base_down=0,
                   epoch_cursor=0,quota=1000,volume_granted=0)
        self.receipt = dict(v=1,incident=history.INCIDENT,at=1010,
            backup="20261211T001102609912Z-924fd7ee45cd45469853dc56adf5d640",
            reason="verified NTP after reboot; controller-lost counters remain uncertain; bounded replacement of current held headroom",
            audit_id=1,grant_bytes=700,old_cycle=old,new_cycle=dict(old,base_reserved=700),
            old_flags=dict(fault=1,time_fault=1,accounting_uncertain=1),
            old_cap=1000,new_cap=1700,measured_bytes=300,lifetime_reserved_bytes=700,
            original_expiry=2000,old_revision=1)
        self.edit("INSERT INTO policy_audit VALUES (1,?,1010,'emergency_recovery_credit',300,1000,1700,700,700)",(DEVICE,))
        self.save()
        self.tick(1060)
        self.assertEqual(self.latest()["evidence"],"unknown")

    def save(self):
        self.edit("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (history.RECOVERY_PREFIX+DEVICE,json.dumps(self.receipt)))

    def advance(self, up=7, down=11, wall=1120):
        self.edit("UPDATE epochs SET up=?,down=?,sampled_at=? WHERE id=?",(up,down,wall,SECOND))
        self.edit("UPDATE devices SET used_bytes=?,lease_until=?,last_seen_at=?",(300+up+down,wall+7,wall))
        self.tick(wall)
        return self.latest()

    def test_receipt_allows_only_new_delta(self):
        self.incident()
        before=self.source.read_bytes()
        x=self.advance()
        self.assertEqual((x["upload"],x["download"],x["evidence"]),(7,11,"activity_observed"))
        x=self.advance(10,15,1180)
        self.assertEqual((x["upload"],x["download"]),(3,4))
        r=self.report()
        self.assertTrue(r["history_incomplete"])
        self.assertTrue(any(x["end"]==1060 and x["evidence"]=="unknown" for x in r["intervals"]))
        self.assertNotIn("recovery_evidence",json.dumps(r))
        self.assertNotIn(history.RECOVERY_PREFIX,json.dumps(r))
        before=self.source.read_bytes()
        self.tick(1240)
        self.assertEqual(self.source.read_bytes(),before)
        self.assertEqual(self.latest()["evidence"],"no_observed_traffic")

    def test_missing_receipt_remains_unknown(self):
        self.incident()
        self.edit("DELETE FROM meta")
        self.assertIn("accounting_uncertain",self.advance()["reasons"])

    def test_mismatching_receipt_or_audit_remains_unknown(self):
        self.incident()
        self.receipt["grant_bytes"]+=1
        self.save()
        self.assertEqual(self.advance()["evidence"],"unknown")

    def test_audit_missing_remains_unknown(self):
        self.incident()
        self.edit("DELETE FROM policy_audit")
        self.assertEqual(self.advance()["evidence"],"unknown")

    def test_second_uncertain_close_remains_unknown(self):
        self.incident()
        self.advance()
        self.edit("UPDATE epochs SET closed=1,uncertain=1,closed_at=1121,stop_reason='controller_lost' WHERE id=?",(SECOND,))
        self.tick(1180)
        self.assertEqual(self.latest()["evidence"],"unknown")
        self.tick(1240)
        self.assertEqual(self.latest()["evidence"],"unknown")

    def test_clock_fault_remains_unknown(self):
        self.incident()
        self.edit("UPDATE devices SET time_fault=1")
        self.assertIn("time_uncertain",self.advance()["reasons"])

    def test_current_fault_remains_unknown(self):
        self.incident()
        self.edit("UPDATE devices SET fault=1")
        self.assertEqual(self.advance()["evidence"],"unknown")

    def test_unrelated_new_account_uncertainty_remains_unknown(self):
        self.incident()
        self.edit("UPDATE epochs SET uncertain=1 WHERE id=?",(SECOND,))
        self.assertEqual(self.advance()["evidence"],"unknown")

    def test_changed_historical_epoch_remains_unknown(self):
        self.incident()
        self.edit("UPDATE epochs SET up=101 WHERE id=?",(EPOCH,))
        self.assertEqual(self.advance()["evidence"],"unknown")

    def test_gap_remains_unknown_and_next_sample_recovers(self):
        self.incident()
        x=self.advance(7,11,1300)
        self.assertIn("sample_gap",x["reasons"])
        x=self.advance(10,15,1360)
        self.assertEqual((x["upload"],x["download"]),(3,4))
