# Domain migration checkpoint — 2026-12-04

Status: STAGED, NOT ACTIVATED. Do not equate this checkpoint with production
migration authorization or completed WAN failover.

## Observed on the Raspberry Pi

- The live numeric home-address setting, two DNSSEC-validating recursive DNS
  observations and two independently queried HTTPS IPv4 reflectors agreed.
- The production Let's Encrypt chain/key were published to the dedicated VPN
  certificate destination. A separate protected runtime configuration was
  created with DNS endpoint and verification name <configured-public-hostname>, system trust,
  and the HTTPS subscription base URL. All three role dry runs passed.
- A disposable network namespace containing only loopback ran the pinned Xray
  binary with the real production public TLS chain, synthetic credentials,
  and synthetic TCP/UDP echo. System trust and name verification passed;
  wrong hostname and wrong VLESS identity failed; traffic counters advanced.
- Both synthetic domain-based phone profiles passed sing-box 1.14.7 parsing
  on Ubuntu. This is not a physical mobile-client or external WAN test.
- A second isolated test using synthetic certificates and accelerated reload
  demonstrated a changed leaf on a fresh handshake, continuous existing
  stream, unchanged worker PID, and monotonically advancing counters.
  Production renewal still requires independent served-chain confirmation.
- The WAN guard planner has 12 passing synthetic unit tests. A disposable
  network namespace on the Pi also exercised actual nft transactions:
  deny the original and changed home addresses, close on DNS disagreement,
  close on kernel timeout without a coordinator, and preserve an unrelated
  UID. The production guard was not installed.
- All existing services remained active, legacy and runtime PIDs unchanged,
  and the live database quick_check returned ok. Two nonrevoked test
  profiles remain unused by recorded accounting, with open unactivated
  timed epochs. Absence of recorded usage is not proof of no unobserved tail.

## Remaining activation gates

1. Build and verify the trusted WAN observation executor and a real
   WAN-change interlock or scoped router hairpin prevention. Polling alone
   cannot eliminate the change-detection window; do not activate the guard
   on production or claim dynamic home-address isolation is complete.
2. Arrange an explicit migration policy for the two existing first-use
   timed test profiles. The old runtime cannot prove an exact final
   accounting tail, so do not simply restart it, clear faults, reset
   usage, edit SQLite, or label unknown usage as zero. A separately
   authorized reissue with a fresh allowance is an alternative to preserving
   the existing profile, not a transparent migration. The legacy FamilyVPN
   pilot remains independent.
3. Before cutover, refresh the staged public certificate/config against
   the actual current WAN identity. Keep the existing runtime and API
   release/config selections, old certificates, firewall and owner access
   intact as rollback references. Stage and verify the new runtime and API
   in an inspected maintenance window.
4. After the new runtime acknowledges the domain config, verify all served
   worker leaves and subscriptions, then integrate unattended renewal
   publication/served verification without restarting the controller.
5. Verify the actual Android and iOS connections from a separate network,
   including DNS bootstrap, exit IP, leakage, quota and expiry cutoff,
   reconnection, throughput, and WAN-change behavior.

No old profile, live firewall, router, active runtime config or production
renewal hook was altered by this checkpoint.
