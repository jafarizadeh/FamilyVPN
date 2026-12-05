# Reliability checkpoint — 2026-12-04
ByNet domain migration remains active with zero active new profiles. Legacy
FamilyVPN remains independent. Controlled restarts of ByNet runtime (including
ingress recovery), public API (including gateway recovery), and private API
passed with protected service invocations unchanged. Full Pi reboot and actual
WAN-address change are deferred while the old profile remains in use/valid.

Root-private checkpoint /var/backups/bynet-recovery-checkpoint-20261204 contains
consistent SQLite copies, effective unit definitions and acceptance receipts.
Both databases were restored and checked in disposable scratch directories.
Daily backup installed at /opt/bynet-backup with bynet-backup.timer enabled.
First backup and separate restore verified; seven verified generations retained,
256 MiB/database bound, atomic publication, restricted known scratch cleanup.
Twelve synthetic backup tests passed. No credential/key export, off-device
backup, full-machine restore or real power-loss guarantee.

Security probes from owner LAN: public app 200, admin endpoints 404, unauthenticated
client status/profile and synthetic invalid subscription 401. TLS verified.
Public gateway CLI test updated to expect explicit bandwidth=None; production
API implementation unchanged. The two optional live gateway tests were skipped.
External path and full security/capacity acceptance are still pending.

Accounting review: runtime shutdown and controller loss can leave unknown
counter tails. Retain all measured usage, uncertainty, time limits and held
quota. Never clear faults, refund quota, or restore a stale accounting DB merely
to enable a client. A durable per-epoch admission/drain proof and conservative
recovery policy need design, synthetic tests and review before deployment.
No new profile was issued. No admin panel work in this checkpoint.
