# WAN controller deployment — 2026-12-04

Status: installed and operating, NOT domain runtime migration.

The separately verified UCG policies are the primary isolation against the
previously demonstrated hairpin and public gateway paths. The Pi guard is
defense in depth, limited to IPv4 output of the ByNet UID on the data
interface. The old 5-second laboratory policy is unchanged by default.
The explicit deployment policy uses 60-second refresh and at most
180-second kernel lease, bounded by the oldest fresh observation. Evidence
must be younger than 10 seconds at issuance. A failed/mismatched observation
closes readiness at refresh, and loss of the executor leaves a bounded
kernel lease, not indefinite permission. There remains a detection window
if router isolation changes or fails. External dependencies can also cause
VPN availability interruption; these limits must be tested before acceptance.

Production boundary:
- /opt/bynet-wan-controller/20261204 (root-owned immutable to service UIDs)
- bynet-wan-guard-init.service initializes closed before ByNet Runtime.
- bynet-wan-observer.service uses the dedicated unprivileged monitoring user.
- bynet-wan-guard-refresh.service validates the boot-bound one-time receipt,
  persists history, verifies and updates only its owned nft table.
- bynet-wan-guard-refresh.timer is enabled and active.
- /var/lib/bynet-wan-guard is root private; receipt handoff is separately
  permission-restricted. No raw addresses or credentials in service logs.
- The executor has CAP_NET_ADMIN and no internet socket address family.
  The observer has no capabilities and no access to root guard state.

Evidence: 54 software tests passed. Actual Pi isolated namespace exercised
the executor with kernel transactions, closed initialization, longer bounded
lease, replay refusal, retention, mismatch closure, restart reconciliation
and missing receipt closure. Actual restricted observer and root service
startup succeeded. The timer independently refreshed successfully; latest
read-only inspection 11:18:55 CET confirmed a ready lease, two successful
refresh results and all inspected existing services active. Old runtime,
legacy pilot and profiles remained unchanged. Boot ordering is configured,
but real reboot, WAN address change and external phone tests remain pending.

Private backup/receipt: /var/backups/bynet-wan-controller-20261204.
Local reviewed installation source: .local/deployment/wan-guard-20261204/deploy.py.
The original runtime config and original firewall tables were preserved.

Rollback is a separate operator action: stop/disable only the new timer,
remove only the runtime 50-wan-guard.conf dependency and reload units before
stopping the new initializer (otherwise dependency stopping may affect
Runtime). Verify owned table and release provenance before removing only
the new bynet_wan_guard table. Preserve private state/history and the UCG
rules. Do not remove the guard while a domain-migrated service depends on
it without an independently reviewed protection plan. No legacy service
restart or profile reset is part of controller rollback.
