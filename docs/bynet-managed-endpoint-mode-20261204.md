# Managed VPN endpoint A/B trial — 2026-12-04

Status: activated on both operational delivery APIs, 18:49 CET.
The owner requested a managed direct-IP alternative after an older
numeric-endpoint profile had worked outside France. No cause of the
foreign-network failure has yet been established.

## Contract

The private admin create form offers default (configured domain) and
direct_ip (trial). The selected method is shown in the device directory
and details. The separate Change connection method form performs an
authenticated POST to /v1/admin/devices/<id>/endpoint-mode, using exactly
{"endpoint_mode":"default"} or {"endpoint_mode":"direct_ip"}.
An existing subscription can switch between methods for a controlled
same-account comparison. Direct-IP trials require registered stable
sing-box 1.14.7 and the matching configured system-trust public domain
installation. Operators cannot supply arbitrary destination addresses.

The flag lives in endpoint_mode_v1:<id> in the existing meta table.
Absence means the original configured default. Invalid stored metadata
is reported as unknown and profile download fails closed. The change
does not increment policy revision, rotate the transport or subscription
credential, change slot, quota, validity, worker lease or epoch. Existing
Runtime code and its configuration fingerprint are retained. The next
profile download changes only the VLESS server from hostname to the
configured numeric IPv4 and removes its endpoint domain_resolver.
TLS SNI, system certificate verification, TCP port, MTU, platform,
ordinary traffic DNS and the narrow portal exception remain identical.
Portal DNS still uses the bootstrap resolver for its exact hostname.
The generated profile, remote HTTPS link and QR refer to the same account.

A new account has its own identity and allocated port. Switching the
same account, then refreshing its client profile, isolates the endpoint
difference more closely. Existing local/remote cached client files are
not rewritten automatically. Refresh the same remote URL with VPN off
or replace the downloaded JSON. Numeric IP delivery is intentionally
not a WAN-change failover mechanism; if the address changes, review
the configured numeric address and refresh the phone profile. Do not
claim it solves filtering, blocked ports or all network restrictions.

## Validation and activation

- Full development regression: 815 run, 806 passed, 9 skipped, no failures
  or ResourceWarning. 117 focused state/renderer/HTTP/browser tests passed.
- Real pinned Sing-Box 1.14.7 accepted synthetic default and direct-IP
  configurations for Android and iOS. The new renderer and three HTTP
  delivery routes were compared with synthetic inputs; the only dial
  differences are the numeric target and removed endpoint resolver.
- On Pi, 154 focused tests passed across the new private/public releases.
  An isolated synthetic database was created using the actual new private
  API Store, accounted/acknowledged using the actual old Runtime Store,
  and rendered in both new role releases. Both modes matched, and usage,
  identity, lease and epoch remained unchanged by a mode switch.
- Source manifests: 38 verified files per release; only state.py,
  profile.py, http.py and bynet.js changed from each role's prior release.
  The public and private authentication implementations were retained
  separately. Both CLI dry-runs and systemd verification passed.
- Current configured numeric endpoint matched DNS at preflight.
  Fresh root-private database backup and scratch restore passed.
  Private and public delivery APIs and gateway restarted. Protected
  Runtime, ingress, legacy VPN and firewall invocation IDs unchanged.
  Two existing accounts and two open epochs preserved; usage monotonic,
  accounting faults unchanged, database schema version 1 unchanged.
  Zero trial-mode records before/after. No real test profile created.
- Management-LAN HTTPS portal, complete QR/font assets and private UI
  verified. Private unauthenticated mode mutation returned 401; public
  GET/POST returned 404/405. No failed units. This is not mobile-network
  acceptance. Real foreign-network tests and authenticated owner UI
  acceptance remain pending.

Private release:
20261204-admin3-portalroute1-sharedqr1-formats1-endpoint1-typography1-endpointmode1.
Public release:
20261204-platform2-portalroute1-sharedqr1-formats1-endpoint1-typography1-endpointmode1.
Rollback receipt:
/var/backups/bynet-endpointmode1-activation-20261204-KAbJywNb/.
Inspect/remove only the two 99-formats4-endpointmode1-release.conf
overrides, reload systemd, restart both APIs and start the gateway.
If a direct-IP account has since been created or selected, review its
delivery behavior before rollback: older APIs ignore the mode flag and
render the previous default. Keep the metadata and live accounting
database; never restore stale usage or restart the protected Runtime.
No firewall/router changes, credential reissuance, commit or push.
