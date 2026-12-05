# ByNet integrated platform HTTPS acceptance — 2026-12-04

The owner authorized repair and final activation of the integrated API/UI.
The production private and public APIs now select immutable release
20261204-platform2. Runtime and ingress remain on their existing
20261204-recovery2b release. The independent legacy pilot and both VPN
engines were not restarted. No production profile was issued.

## Root causes and corrections

The initial activation failed a direct backend probe because the existing
firewall intentionally denies that access even from root. The subsequent
activation revealed a real large-response defect: an accepted backend
socket could be closed while TCP still had queued bytes, losing the socket
ownership metadata required by the existing packet rules. Reproduced on the
target kernel in an isolated namespace: 127232 of 362150 bytes before,
362150 bytes and matching SHA256 after bounded response draining.
Platform2 holds the public accepted socket after SHUT_WR until the kernel
send queue is empty, with adaptive bounded polling and a maximum two-second
wait. This does not claim delivery on timeout.

The same socket lifetime issue independently affected Caddy's public TLS
connection when a client requested Connection: close. A real Caddy lab
reproduced a partial 208896-byte transfer; keepalive succeeded. The reviewed
public TCP rules now record an exact conntrack mark on the expected UID's
SYN-ACK, reject a known foreign UID, and permit a non-SYN established reply
on the exact owner-proven flow when socket metadata is lost. No blanket
accept, new connection permission, backend or UDP change. Only three
public-table rules were inserted atomically; the complete persistent nft
file was updated after isolated syntax verification. The host had no
existing nft mark assignment/consumption rules at the time of review.
Reserve the mark and recheck conflicts on future host changes. This is
not an exhaustive security proof against privileged host compromise.

## Validation

- Local offline suite: 799 tests, 790 passed, 9 skipped, zero failures on
  rerun and zero ResourceWarning. Initial run had one Ingress shared-bandwidth
  test error (IncompleteReadError); the individual test then passed three
  consecutive executions and the full rerun passed. No ingress code changed.
- Platform2: 126 focused tests passed on Pi before this gateway-rule addition.
- Public host policy: 21 synthetic tests passed.
- Real isolated Caddy/HTTP on Pi: all 10 assets with explicit close passed;
  16 large responses with 8 concurrent workers passed; foreign listener and
  unauthorized upstream UID denied. Reproducible opt-in lab:
  scripts/bynet_gateway_flow_lab.py (fresh network namespace only).
- Installed private API and public HTTPS gateway accepted at 15:50 CET:
  all 11 public asset routes matched local SHA256 in HTTP/1.1, HTTP/2,
  and HTTP/1.1 explicit close; Python HTTPS explicit-close JS and QR file
  checks passed. Sixteen more complete large downloads at concurrency 8.
  Normal trusted TLS; public admin and history routes denied.
- Final observation 15:51 CET: zero failed units, WAN guard ready,
  history sampling successful, no nonrevoked ByNet devices/open epochs,
  private admin JavaScript matches through the existing desktop SSH forward.
  Direct unapproved loopback public API connection denied.
- Protected pilot, guard, xray, runtime, ingress and firewall service
  invocation records unchanged. No router change, no Pi reboot.
- Fresh local SQLite backup generation verified and scratch restore passed.

## Rollback and limits

Root-private gateway-rule backup:
  /var/backups/bynet-gateway-flow-20261204-7egh3t2c/
Old persistent hash 5c77557cb0673439a1c4969db34f54f9f4c9eb00d91a28d96cfc7d8c4c16f5ef.
New persistent hash d3fba12255995052941730dd00f0f5036b0d111f17f47ec0cdf0ca93eedb6ae1.
Rollback must inspect current rules and exact comments before deleting only
the three new handles in a single transaction and restoring the saved file.
Never reuse old handles after rule reload or delete unrelated rules. The
older policy reproduces the transfer defect.

Root-private API activation receipt:
  /var/backups/bynet-platform2-flow-activation-20261204-EtgFh5Gu/
Remove only reviewed 90-platform-release.conf overrides, reload systemd,
restart only the two API services and start the gateway, if rollback is
necessary. Keep runtime and legacy untouched. Do not restore a stale
accounting DB over new usage. Older API releases remain on disk.

The deployed public HTTP tests were conducted from the management LAN using
the domain and normal CA validation, not an independent cellular network.
Cold boot with the new persistent rules, mobile imports, authenticated
tunnel traffic, quota and expiry, simultaneous shared-account consumption,
and actual WAN changes remain unverified. Portal concurrency is not VPN
capacity. The operational administrator password has not been enrolled;
the owner must set it in an interactive private terminal. Do not copy the
local preview password or its hash to production. No default password.
