# TEST Shadowsocks 2022 — 30-day longtrial (2026-12-04)

## Operational acceptance

The one-shot independent TEST service was upgraded and activated at
2026-12-04 20:45:06 CET. Its 100,000,000,000-byte allowance and 30-day
deadline are shared by the two platform variants of a single trial identity.
The deadline is 2027-01-03 20:45:06 CET. The old 20-minute trial was stopped
with a recorded lower bound of zero bytes; its consumed and terminal
receipts were preserved without copying its credentials. The new trial
issues new profiles; old short-trial profiles no longer work.

Release: /opt/bynet-test-candidate/20261204-ss-test4-longtrial.
The dedicated systemd drop-in 30-longtrial.conf selects this release and
2592000-second RuntimeMaxSec. Restart=no and the one-use arm condition
remain. Existing UID, capabilities, worker isolation and router forwarding
are unchanged. No operational ByNet database/account was modified during
this upgrade.

## Evidence

- 15 focused unit tests passed on Ubuntu and Pi.
- Synthetic isolated kernel TCP/UDP and guard-expiry tests passed on Pi.
- Actual systemd sandbox with a compressed 10-second synthetic trial
  demonstrated pause on unavailable WAN proof, resume on valid unchanged
  scope, terminal time limit, durable status and cleanup.
- Live activation acknowledged both data listeners and the private
  stats listener under the dedicated worker UID, a short kernel readiness
  lease and two protected profile files. Initial quota 100 GB, measured
  bytes zero. All protected service invocation records unchanged.
- Activation receipt: /var/backups/bynet-test-ss-longtrial-activation-q951VhPm.
- Previous short trial receipt preserved at
  /var/backups/bynet-ss-longtrial-selection-20261204-rki7gapa/short-trial-state.

## Operational limitations

This is still an independent trial, not an ordinary managed panel account.
Aggregate private status.json checkpoints update every 30 seconds and on
state changes. Measured counts are lower bounds; remaining credit is an
upper bound, and polling does not impose an exact byte ceiling. Expiry
uses both monotonic and wall-clock deadlines with a systemd runtime cap.
Readiness is fail-closed and cannot be extended past the trial deadline.
Transient unavailability of the existing WAN proof pauses the trial; only
the original verified scope can resume. A changed home IP, exhausted
history, structural failure, lost telemetry or process failure cannot be
silently waived. Reboot or unexpected exit is not automatically rearmed;
the consumed receipt and lower-bound status must be reconciled first.
A month of configured validity is not a guarantee of uninterrupted service.

The new native profiles remain in the protected trial state directory on
Pi. No credentials were transferred by this activation. No independent
external phone connectivity or throughput test has been performed.
The four managed Domain/Direct-IP trial accounts separately retain their
100 GB each and 30-day policy. No commit/push.
