# Owner bandwidth policy — infrastructure acceptance
Recorded 2026-12-04.

## Required behavior
- Normal/default mode: no intentional ByNet software bandwidth ceiling, no
  compulsory per-device rate cap, no traffic quota reset. Existing time and
  volume policies remain independent and enforced. Actual throughput remains
  constrained by the hardware, ISP, client path and competition for resources.
- Home Priority mode: an explicit private administrator action sets a
  temporary aggregate bandwidth budget for the new ByNet VPN, across upload
  and download and all active sessions. Users share the budget. It is not a
  per-device speed guarantee. A duration is required; cancel and expiry restore
  the default without modifying a device profile or quota.
- Never throttle unrelated home devices, management, HTTPS portal, SSH or
  the independently authorized legacy pilot through this control.
- The UI must report the effective policy from the actual controller, not an
  optimistic setting or guessed state. Show unavailable on control failure.
  Keep admin authentication and public route separation.
- No router-wide traffic shaping or permanent fairness/individual rate limit
  is authorized by this requirement. Do not silently introduce such a limit.

## Validation
1. Compare unrestricted relay throughput/CPU with original baseline under
   the same isolated workload. Ensure no rate-limit sleeping when unlimited.
2. With two or more synthetic clients and both traffic directions, verify
   the aggregate cap after the documented burst/warm-up interval. Record
   the time window, measured bytes, configured rate and tolerance.
3. Enable, change, cancel, and expire the cap during an open transfer;
   verify progress and return to unrestricted mode. Test cancellation,
   backpressure and idle timeout with a deliberately low cap.
4. Deny malformed/oversize requests and unauthorized control peers; verify
   private API authorization and public API rejection.
5. On the actual Pi, confirm no change to legacy pilot, home devices,
   routing/firewall or worker accounting. Only deploy after reviewing
   dependencies, backup/rollback and brief ingress/API outage implications.
6. Physical WAN speed/latency/20-device stress and home traffic competition
   remain separate operator acceptance; do not generate saturation without
   arranging the test. A relay-payload cap cannot guarantee WAN wire-rate
   or reserved home bandwidth because of packet overhead, buffering and
   other traffic. Report that limitation explicitly.

Observed current baseline: Pi Ethernet negotiated 1000 Mbps full duplex.
This is a LAN link property, not an ISP or VPN speed measurement.
