# Accounting recovery phase 1 — deployed, 2026-12-04
Release: /opt/bynet/releases/20261204-recovery1. Runtime-only immutable
release selection, no schema migration, no public/private API or UI
replacement. Existing domain config and WAN guard retained. The independent
FamilyVPN pilot was not restarted. Zero new active ByNet profiles throughout.

Validation: 126 offline regression tests, an actual SIGKILL of a synthetic
accounting process with five recovery cases, and six real Xray loopback
integration tests on the Pi in a disposable network namespace. The optional
20-worker scale case was skipped in this run. No physical phone or external
WAN test. The tests do not establish exact final-tail accounting or a real
power-loss guarantee.

The new runtime durably removes the preflight-only proof before construction,
then holds the SQLite writer lock through the final policy check and launch.
Recovery retains counters and expiry; only proven never-launched epochs can
close without a new uncertainty penalty. An exposed unlimited profile with
unambiguous existing time policy and no prior fault can resume after controller
loss. Finite quota and unknown first-use timing remain conservative. An
exposed but idle timed worker is not proven never used. A durable ingress
admission/drain protocol and bounded authenticated accounting remain future
design work; never clear fault flags or restore stale allowances merely to
restart users. The backup is a root-private SQLite snapshot with integrity
check and unit definition at /var/backups/bynet-accounting-recovery-20261204.

Rollback: only when no active new profiles/open epochs, remove the reviewed
70-accounting-recovery.conf drop-in and reload/restart ByNet Runtime, verify
ingress and preserved services. Do not restore an older accounting snapshot
over live usage. The old code must not be used to reinterpret open markers.
No router, certificate, legacy or profile change is part of rollback.
