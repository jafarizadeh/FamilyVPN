# ByNet bandwidth control — development checkpoint 2026-12-04

Normal mode has no intentional rate limit. The optional temporary aggregate
cap is shared across both directions and all sessions of the new ByNet ingress.
The legacy pilot is independent. A private admin-only API bridges to a
group-restricted Unix socket with Linux peer UID verification. No public API
route can set the policy. The cap expires by monotonic time and is not retained
after relay restart. Changes take effect within the running relay without
requiring client re-enrollment. This is ciphertext payload pacing, not a WAN
wire-rate guarantee or QoS reservation. Network buffers, overhead and
unrelated traffic remain outside this cap.

## Evidence
- Development regression groups: bandwidth 12, ingress 19, HTTP 40,
  admin UI 2 (also repeated), state 25, customer web 2, all passed on Ubuntu
  outside the restricted development-agent sandbox.
- Disposable local transfer: four concurrent echo connections, combined
  directions; 100 Mbps cap measured 99.92 Mbps, 16,777,216 bytes.
  Unrestricted local transfer measured 8604 and 8999 Mbps in two runs.
  Loopback is not a WAN or VPN benchmark and does not prove Pi throughput.
- Direct bounded WAN test using Cloudflare measurement endpoints:
  Pi 766.49 Mbps download, 628.73 Mbps upload; idle median RTT 10.2 ms,
  download-loaded 24.2 ms, upload-loaded 9.74 ms. Ubuntu 726.64 Mbps
  partial download (one HTTP 429; not a definitive result), 720.01 Mbps
  upload. Private measurement receipts retained locally. Tests were
  sequential, not simultaneous competing benchmarks.

## Deployment gate
Not installed on the Pi. Review full source and filesystem/service boundaries
before deployment. In particular, keep the control socket inaccessible to
the public API, even though its account UID is shared with the private API;
verify permissions and mount-namespace isolation, ensure root-owned ancestors,
and provision an appropriate owner/group for the dedicated socket directory.
No new public listener. Back up unit files, configs, and release selection;
verify rollback, preserve the legacy pilot and worker accounting. Replacing
ingress may interrupt established new ByNet sessions. The default must be
unlimited. Test the actual Pi and separate physical WAN clients before
acceptance, including high-rate load, expiry, cap toggles on live connections,
failure handling, and security. No router-wide limiter or new firewall change
is needed for this candidate.
