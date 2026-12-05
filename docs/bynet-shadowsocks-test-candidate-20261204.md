# Independent TEST Shadowsocks candidate — 2026-12-04

Status at 19:41 CET: **inactive staged source; not an operational VPN**.
The owner approved an independent Shadowsocks 2022 connectivity test.
No existing service, profile or accounting record was changed.

## Completed

- scripts/bynet_shadowsocks_trial.py contains pure native Android/iOS
  profile and Xray worker renderers, a separate deny-by-default WAN
  firewall candidate, strict stats parsing, a monotonic one-use duration
  and observed-byte limit, and isolated-lab supervision.
- Default proposed trial ceiling: 3 GB measured and 20 minutes from
  process launch. These are candidate settings, not live quotas. A
  polling cutoff is not exact: a 1,000,000-byte laboratory cap stopped
  at 2,101,604 measured bytes after a fast 2 MiB response. No finite
  exact overshoot bound is claimed.
- Six synthetic unit tests passed on Ubuntu and on Pi.
  Sing-Box 1.14.7 accepted the synthetic mobile configs; nft checked
  the separate table syntax inside a disposable namespace only.
- Actual Xray 26.11.9 on Ubuntu and actual ARM64 Xray 26.11.9 on Pi
  transferred synthetic TCP traffic through the Shadowsocks worker,
  stopped the owned process at the byte limit, time limit and injected
  stats failure, and rejected a new request after each stop.
  The Pi client in these tests was Xray, not physical Sing-Box mobile.
  The earlier separate Sing-Box lab demonstrated TCP/UDP and rejected
  wrong authentication. These are isolated loopback-only results.
- Source and tests were digest-verified and staged root-owned at
  /opt/bynet-test-candidate/20261204-ss-test1/. Its STATUS.txt explicitly
  declares the inactive candidate. There is no live activation entrypoint,
  installed systemd service, credential or mobile profile in that release.
- Protected unit invocation records remained unchanged during staging;
  final observation: six nonrevoked accounts, six open epochs, zero
  accounting/time faults, zero failed units, no new trial TCP/UDP listener.
  Management-LAN HTTPS probe passed; not independent WAN evidence.

## Remaining operational gate

Proposed separate data port 21580 TCP/UDP, stats port 21581 loopback only.
Both data/stat ports were free on Pi. Do not expose the stats port.
The existing forwarded VPN range and active admission gate are not
repurposed. Flint's known WAN-side SSH endpoint was unreachable from
Ubuntu; the data-side gateway's SSH TCP endpoint was reachable from
Pi, but the host had not been authenticated in the Pi user's existing
known-hosts database. No authentication or router write was attempted.

A separate, protected service identity, one-shot admission and lifecycle
unit, continuously fail-closed WAN readiness/history monitor for that
identity, and actual host isolation acceptance remain required before
installing an operational service. The independent firewall template
deliberately starts with an empty readiness set; it must not be used
as an authorization to forward external traffic. Then use reviewed
dedicated UCG and Flint forwarding through supported management
interfaces and verify the actual external path. Only after these gates
pass issue protected test credentials and a native profile. The
existing managed panel/accounting does not yet include this candidate.

Do not open a new WAN forward, bypass the existing admission/egress
guard, restart the operational runtime, reuse legacy credentials or
restore stale accounting data to accelerate the test.
No live profile generated; no commit/push performed.
