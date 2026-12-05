# Accounting recovery phase 2 — deployed, 2026-12-04
Active Runtime/Ingress release: /opt/bynet/releases/20261204-recovery2b.
No schema migration or API/UI replacement. No active ByNet profiles were
issued. The old independent FamilyVPN pilot was not restarted.

An opt-in Unix socket grant destroys a per-epoch untouched marker in its
own committed SQLite transaction before a positive response. Only the
dedicated ingress UID can request the fixed-port grant; the relay checks
the actual connected worker UID and keeps that stream. The worker data
path on loopback is restricted to ingress UID by a dedicated nftables
table. Its systemd unit is ordered before and required by Runtime.
Marker evidence is trusted only in gated mode with this boundary intact.
The marker is bound to the exact device/epoch/revision/usage/time state;
nonzero or invalid samples and grants destroy it. Zero samples alone
are not proof. A grant does not prove authentication or actual usage.
Policy changes, anomalies, and indeterminate exposure remain conservative.

First installation rejected the socket directory ownership under systemd
and automatically rolled back; the protected services stayed unchanged.
The second installation provisions the directory through the independent
firewall unit, retains exact owner/group/mode checks, and allows reclaim
of a verified stale socket only under the runtime ownership lock. The
live empty gate denies admission. Normal restart and actual SIGKILL of the
empty Runtime passed; automatic restart and socket recovery took 5.83 s.
No claim of a whole-host reboot or power loss test.

Validation: 154 software/regression tests passed. A disposable network
namespace on the Pi tested real UID separation, firewall scope, actual
grant/denial and gate loss; 20 and 40 simultaneous local grant requests
all passed after backlog adjustment. Real Xray in a separate namespace
preserved unused quota and activation through graceful stop and abrupt
controller death. These are not 20 physical phones or external WAN tests.

Remaining: exact unrecorded authenticated bytes after actual traffic cannot
be reconstructed from the current in-memory Xray counters after power loss.
Finite quota/unknown first-use exposure must not be silently refunded.
External connectivity, real WAN-address change and full power-loss recovery
remain untested. The root-owned firewall and ingress pairing must remain
intact; manual deletion or running another ungated ingress invalidates
the proof assumptions.

Backup/receipts: /var/backups/bynet-admission-recovery-20261204-r2b.
The failed attempt's private artifacts remain inactive for review.
Rollback only with zero active profiles and no open epochs: stop Runtime
and Ingress together, remove the two 80-admission.conf selections and
the reviewed admission firewall unit, reload units, stop the dedicated
firewall unit, verify and remove only its owned table, restore previous
release selections, restart new ByNet services and confirm legacy state.
Never replace live accounting with an older SQLite snapshot.
