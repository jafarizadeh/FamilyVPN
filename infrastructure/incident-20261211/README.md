# ByNet incident hardening — 2026-12-11

## Scope and evidence
This is a reproducible hotfix bundle for the actual deployed Dec 6 private and public portal releases, not a new complete application tree. No account IDs, profiles, passwords, private keys, live database files, or individual consumption records are included.

A reboot started the accounting services before NTP synchronized; unresolved old workers caused fail-closed holds. Ten current accounts were restricted. The administrator authorized immediate restoration. A bounded replacement allowance was recorded against the retained incident reserve, preserving measured usage, original expiry, identity, and uncertainty. The previous reserve and audit remain durable. A backup was taken before the grant and verified.

## Renewal hotfix
Base SHA-256 for backend/bynet/independent_renewal.py:
5fec28cb2a39d239b3a5b79d6aaa6e405f07f23ed2169d2f4402fc2d763d0f14

Apply independent_renewal.patch to the matching base; place recovery_history.py in backend/bynet and the regression test in tests. It recognizes only the already audited incident receipt, verifies accounting baselines, original reserve and grant, audit and the single controller-lost epoch. It grants no credit itself; a subsequent unexplained closure remains held. Normal renewal settings, expiry and counters are preserved.

Qualified: 139 tests run, 138 passed and one optional frozen-source fixture skipped. Detached copy of all ten live registrations: nine renewal plans current, one off; zero premature grants. Deployed two immutable portal releases (20261211-incident-renewal-private-v1 and public-v1), without restarting VPN runtime or ingress. The first activation was rolled back because a same-host gateway probe did not follow the allowed network path; the second activation used an actual Ubuntu HTTPS probe and succeeded. Authenticated admin status: 10 active / available, scheduler OK, nine current and one off, zero blocked.

## Boot and shutdown
Install startup_ready.py at /usr/local/lib/bynet/startup_ready.py and the unit at /etc/systemd/system/bynet-startup-ready.service. The gate waits for NTP confirmation, expected wired IP and default gateway, and a valid wall clock relative to the stored clock. The matching dependency drop-in is installed on bynet-api, bynet-public-api, bynet-runtime, bynet-public-lan-route, bynet-activity-history, bynet-wan-guard-refresh, bynet-wan-observer, bynet-domain-monitor, bynet-backup, and bynet-acme-renew services. The gate was exercised live and unit dependency verification passed. No reboot was performed. If NTP or the wired route cannot be confirmed, startup deliberately waits instead of using an untrusted time or path.

The existing HTTPS return-path service was started after network readiness, restoring verified local and public routing. Preserve the existing runtime graceful shutdown path (ingress before runtime, mixed kill mode, 60s timeout). Do not unplug the Pi or use forced shutdown. Sudden loss of power can still leave unrecorded traffic and correctly invoke the fail-closed accounting policy; this incident-specific patch does not waive future uncertainty. A UPS, reliable storage and a scheduled controlled reboot test remain recommended. The Raspberry Pi OS default volatile system journal is not changed.

## Backups
Existing daily snapshots verified by hash and SQLite quick_check; a transient backup attempt failed, but the next run succeeded. 62-bounded-retry.conf allows bounded retries after failure. Pre-recovery and current data/history snapshots were copied to owner-only ~/.local/share/bynet-backups on Ubuntu. The timer copies completed daily backup generations, validates manifest hashes and detached SQLite integrity, and atomically publishes owner-only files; first run succeeded. A local user timer runs around 04:15 Europe/Paris when the workstation/user manager and network are available; it catches missed runs when started again. No automatic deletion of Ubuntu backups. Protect and encrypt workstation backups as appropriate; no secrets or databases in Git.

## Rollback guidance
Keep old immutable portal releases. To revert only this renewal hotfix, disable its specific API release-selection drop-ins and reload systemd, then restart only the two API services and start their public gateway; test canonical HTTPS and preserve VPN runtime/ingress. Never restore an older live database or erase incident receipts just to revert software. Boot readiness and backup settings are independent. Rollbacks requiring a service interruption should be performed by an authorized operator during a maintenance window.
