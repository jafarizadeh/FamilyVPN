# WAN startup ordering and address-change review — 2026-12-04

## Observed evidence

On the second controlled reboot the observer started at 13:07:59 CET,
initializer at 13:08:00, initialized closed at 13:08:01, observer completed
at 13:08:02, first refresh was rejected at 13:08:03. Automatic refreshes
at 13:09:04, 13:10:05, and 13:11:06 reported ready. Last inspected state
had zero failed units. This chronology suggests a startup ordering race,
but the redacted error alone cannot prove the precise production cause.

## Offline reproduction

The new startup regression creates a synthetic receipt with one sample taken
before initialization and the rest after it. The existing strict consumer
rejects it. A wholly fresh receipt succeeds without changing freshness or
replay protections. The new WAN-change regression simulates address change
while DNS still reports the old address, requires closed readiness and retained
old/new deny history, then verifies that fresh agreeing observations restore
readiness. Reboot retains history and rejects the previous boot receipt.
All 56 focused tests passed. No actual WAN address change was induced.

## Candidate correction (not installed)

The review-only drop-in in infrastructure/bynet-wan-observer.service.d/20-boot-order.conf
orders observation after initialization and network-online.target and requires
successful initialization. Keep the existing refresh relationship and its
failure-closure behavior; do not make a failed observation silently skip a
refresh that must close readiness. Do not widen policy, change lease/freshness
limits, erase stored history, change router/DNS configuration, or touch legacy.
Before production use verify the full merged dependency graph, check for cycles,
back up the effective unit and validate the reviewed candidate on the target.
Static fixture checks do not prove actual boot behavior. No live installation,
service restart, real WAN change, or additional reboot was performed here.
The earlier remote inspection was blocked by the tool safety control; it was
not retried or bypassed. The candidate remains pending authorized live review.

## Approved live installation — 13:17:52 CET

Following explicit owner approval, the reviewed unit ordering override was
installed at /etc/systemd/system/bynet-wan-observer.service.d/20-boot-order.conf.
Systemd static verification passed, daemon-reload completed, and the effective
Requires/After/Wants dependencies were checked. No service restart or reboot.
The root-private receipt and pre-change unit metadata are in
/var/backups/bynet-wan-boot-order-20261204-cMCze3Uv/. The prior override did not
exist. All eight protected service invocation IDs and main PIDs were unchanged.
Rollback: remove only the installed override and daemon-reload; leave all
existing service units and firewall rules intact. Do not remove any unrelated
unit overrides.

At 13:18:13 the existing timer automatically started the observer, which
completed before refresh; at 13:18:14 refresh reported Ready, lease 177611 ms,
exit 0. No failed units. The public portal and all five HTTPS boundary checks
passed from the management LAN. No live WAN address change, new reboot or
external tunnel test performed. The corrected cold-start ordering remains to
be proven on a future authorized maintenance reboot. Earlier synthetic
validation remains 56/56. No firewall rules, profiles or router configuration
were changed.
