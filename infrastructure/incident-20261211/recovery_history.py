"""Recognize an audited, bounded replacement of the Dec 11 controller-loss hold.

This is deliberately scoped to the existing incident receipt. No new credit is
issued here; no epoch is relabeled, counter reduced, or fault silently cleared.
Any new unexplained closure remains subject to the normal fail-closed checks.
"""
import json

from . import policy_credit
from .errors import require

INCIDENT = "20261211-reboot-recovery-v1"
PREFIX = "incident_recovery_credit_v1:" + INCIDENT + ":"


def checkpoint(store, row, value, epochs, now):
    if not any(e["closed"] and e["uncertain"] and
               e["stop_reason"] == "controller_lost" for e in epochs):
        return 0
    saved = store.db.execute("SELECT value FROM meta WHERE key=?",
                             (PREFIX + row["id"],)).fetchone()
    if saved is None:
        return 0
    require(type(saved[0]) is str and len(saved[0]) <= 16384)
    r = json.loads(saved[0])
    require(type(r) is dict and set(r) == {
        "v", "incident", "at", "backup", "reason", "audit_id", "grant_bytes",
        "old_cycle", "new_cycle", "old_flags", "old_cap", "new_cap",
        "measured_bytes", "lifetime_reserved_bytes", "original_expiry",
        "old_revision"})
    require(type(r["v"]) is int and r["v"] == 1 and r["incident"] == INCIDENT
            and policy_credit._time(r["at"]) and r["at"] <= now
            and policy_credit._integer(r["audit_id"], 1, 2**63 - 1)
            and policy_credit._integer(r["old_revision"])
            and row["revision"] > r["old_revision"]
            and r["backup"] == "20261211T001102609912Z-924fd7ee45cd45469853dc56adf5d640"
            and r["reason"] == "verified NTP after reboot; controller-lost counters remain uncertain; bounded replacement of current held headroom")
    flags = r["old_flags"]
    require(type(flags) is dict and set(flags) == {"fault", "time_fault", "accounting_uncertain"}
            and all(type(x) is int and x in (0, 1) for x in flags.values())
            and flags["fault"] == flags["accounting_uncertain"] == 1)
    from . import independent_renewal as renewal
    old, new = r["old_cycle"], r["new_cycle"]
    require(type(old) is dict and type(new) is dict and old.get("v") == new.get("v") == 3)
    held, measured, grant = r["lifetime_reserved_bytes"], r["measured_bytes"], r["grant_bytes"]
    require(all(policy_credit._integer(x) for x in (held, measured, grant, r["old_cap"], r["new_cap"]))
            and grant > 0 and measured + held == r["old_cap"]
            and new == dict(old, base_reserved=held)
            and grant == held - old["base_reserved"]
            and r["new_cap"] == r["old_cap"] + grant
            and row["reserved_bytes"] >= held and row["used_bytes"] >= measured
            and row["accounting_uncertain"] == 1)
    old_cap, old_duration = renewal.limits(old)
    new_cap, new_duration = renewal.limits(new)
    require((old_cap, new_cap, old_duration) == (r["old_cap"], r["new_cap"], new_duration))
    for cycle, cap in ((old, old_cap), (new, new_cap)):
        renewal.validate(dict(row, quota_bytes=cap, validity_seconds=old_duration,
                              used_bytes=measured, reserved_bytes=held), cycle)
    # The receipt is valid for this accounting boundary only. Edits or normal
    # additive grants may alter future limits but not the measured baseline.
    require(all(value[k] == new[k] for k in (
        "base_used", "base_reserved", "base_up", "base_down", "epoch_cursor",
        "index", "start_offset")))
    audit = store.db.execute(
        "SELECT at,action,measured_before,quota_before,quota_after,reserved_before,reserved_after "
        "FROM policy_audit WHERE id=? AND device_id=?", (r["audit_id"], row["id"])).fetchone()
    require(audit is not None and tuple(audit) == (
        r["at"], "emergency_recovery_credit", measured, old_cap, new_cap, held, held))
    prior = [e for e in epochs if e["started_at"] <= r["at"]]
    require(bool(prior) and all(e["closed"] and e["closed_at"] <= r["at"] for e in prior)
            and old["base_used"] + sum(e["up"] + e["down"] for e in prior) == measured)
    candidates = [e for e in prior if e["uncertain"] and e["stop_reason"] == "controller_lost"]
    require(len(candidates) == 1 and candidates[0] is prior[-1])
    return candidates[0]["position"]
