# Phase 04 — Private Xray stage

A separate VLESS/TLS systemd service is deployed on the dedicated Raspberry Pi. It is restricted to the Flint-side private Ethernet interface, uses a temporary private CA and an individual test-client identifier, and does not start automatically after reboot. Its configuration and credentials remain outside Git. The earlier installed but inactive xray.service is unchanged. No public port forward or change to a router configuration has been made.

## Operator workflow

- Deployment and full removal: scripts/private_stage.py, root only, on the dedicated Pi. Run with an explicit private Ethernet listen address and matching LAN subnet, or use --remove to remove only the marked stage. Review before executing. The script refuses existing stage paths and an active original Xray service.
- Verification: scripts/verify_private_stage.py, root only, on the dedicated Pi. The script uses a temporary loopback SOCKS client and canary; no real mobile profile is exported.
- Stage and firewall units: familyvpn-stage.service and familyvpn-stage-firewall.service. The stage depends on its separate firewall unit. Stop both before other work affecting the Xray UID. A marker controls the removal path.
- The temporary private CA is not installed in system trust. Its signing key is removed after signing. The stage certificate expires after 30 days; it is not a public production certificate. Keep the owner-test profile and server key protected; do not share the test profile.
- The host firewall prototype blocks Xray-UID connections to private/reserved IPv4 destinations and the observed home WAN IPv4, rejects outbound IPv6 from that UID, and allows established replies. It does not change other UID policies. Revisit WAN address changes, DNS and firewall lifecycle before any public deployment.

## Observed results

The initial stage failed configuration validation because the restrictive umask prevented the service group from traversing the configuration directory. Full cleanup and a permission correction resolved this. The resulting stage and repeated fresh deployment passed:

- authenticated TLS/TCP HTTPS;
- actual VLESS UDP forwarding to a DNS resolver;
- rejection of an unauthorized client and wrong TLS hostname;
- private IPv4 loopback canary rejection by both the proxy and host UID policy;
- rejection of the host IPv6 loopback canary by the host UID policy;
- TLS certificate verification from the Flint LAN;
- rejection of a connection to the staging port through the Pi Wi-Fi address;
- stopping and removing the staging service, units and dedicated nftables table without breaking SSH or Ethernet internet;
- fresh redeployment after removal and successful repeated validation.

A first listener check immediately after restart was premature; subsequent inspection verified the intended Ethernet-only listener. These are private-stage tests, not mobile, WAN, comprehensive isolation, or carrier acceptance. No call quality claim is made.

## Remaining deployment gates

1. Select the actual mobile-compatible production transport and trust configuration. The temporary CA is a lab mechanism, not a recommendation to install a private root CA on family phones.
2. Prepare fresh supported gateway backup, and review staged forwarding, ingress, egress and rollback; re-evaluate firewall policy if the public address changes.
3. Verify the actual owner-device connection outside the home, DNS behavior, IPv4/IPv6 home-network isolation and reconnection.
4. Test both phone platforms on the intended mobile network and real bidirectional audio/video.

AmneziaWG on Flint is still blocked by the previously observed isolated kernel-test failure. This stage does not diagnose or resolve that issue. Do not repeat the failing kernel experiment on a live router.
