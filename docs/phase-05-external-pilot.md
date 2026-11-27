# Phase 05 — Owner iPhone LAN acceptance and external pilot preparation

## Observed on 2026-11-27

- The owner imported the private iOS profile into sing-box MT and started the tunnel on the Flint Wi-Fi. Dashboard snapshots showed an active tunnel and, after 5 minutes 18 seconds, 205 MB downloaded and 7.3 MB uploaded, with 18 MB client memory. These are app-reported values, not a throughput benchmark.
- At two separate checks the Pi showed 15 and 27 established stage TCP connections from one other Flint LAN peer, with traffic on the sockets. The dedicated stage, its firewall, SSH and periodic guard were healthy. No traffic payload or peer identifier was retained.
- The owner confirmed Safari browsing, YouTube playback and Telegram messaging worked. WhatsApp voice/video, physical Android, leakage/isolation on the phone, reconnection and external carrier tests remain NOT_TESTED.
- The owner downloaded a new UniFi OS System Backup from Control Plane > Backups at 09:15 local time. A protected Ubuntu copy (275968 bytes, mode 0600, parent 0700) matched the original SHA-256 and size. The original remains intact. Backups now exist for all three project devices. Restore on a representative device has not been performed; the backup is not a proof of recovery.

## Independent isolation experiment

The dedicated Pi supports systemd 257 service cgroup IP filtering. Using temporary, non-root test services, the operator observed successful unconfined positive controls, rejection of IPv4/IPv6 loopback canaries, and successful external HTTPS while applying IPAddressDeny and RestrictNetworkInterfaces. A separate TCP-only test to the authorized Flint LAN HTTP port succeeded before/after the test and failed under an independent IPAddressDeny private-range restriction. No admin request or credentials were exchanged. Existing Xray stage/firewall/guard/SSH stayed active. The first attempt failed because the systemd executable was not in PATH; using systemctl --version corrected the precheck.

These results demonstrate an additional kernel enforcement mechanism in the test units. They do not establish that the running Xray stage has this policy, nor that all private/hairpin paths or actual WAN forwarding are safe. The existing private-stage units and rules were not changed.

## External owner-only pilot plan (not activated)

- Preserve the working private iOS profile. A separate candidate was rendered in protected Ubuntu local storage from the existing individually issued owner-iOS credential. Only its destination was changed to the current verified public IPv4 (UCG WAN and Pi external observation matched). Port, server-name verification, embedded temporary CA, no-direct-fallback policy and client identity were retained. The candidate has not been imported or connection-tested. No production/public CA was issued.
- Obtain the public source IPv4 observed by the owner's French mobile network with Wi-Fi and VPN disabled. Validate that it is a global unicast address distinct from the home WAN. It may change or be shared under carrier NAT; this restriction is a defense in depth for a short authorized pilot, not an identity or permanent family-access strategy.
- Before any external forward, configure a separately reviewed external-only stage mode with independent service-level private/IPv6 and home-endpoint restrictions, dedicated Ethernet routing and source-restricted ingress. Update the actual firewall and matching guard/preflight expectations together; do not disable the guard to make a forward work. The current LAN stage is intentionally restricted to LAN sources and is not external-ready. Retain a protected rollback of service and router configuration.
- Use only a narrowly scoped, temporary TCP port-forward on UCG and Flint, to the designated stage port, limited to the observed mobile source. Avoid broad ingress, UPnP, DMZ, hairpin/reflection and management-port exposure. Confirm NAT preserves the intended source; revert if it does not. The UCG vendor UI supports limiting a forwarding rule to specified source addresses. Use supported router interfaces and verify applied policies.
- Verify private destination blocking, authorized TLS and DNS behavior, unauthorized connection rejection and actual owner cellular traffic. Remove the temporary forward and restore LAN mode after the test. A change or uncertainty in home/source IP, effective policy, or trust must block or end the pilot.

The private CA remains confined to the client profile and is not installed device-wide. This pilot is not a production trust or renewal solution. A stable owner-controlled DNS name with a public trusted certificate, renewal and endpoint-change handling are still unresolved. No real external connection, public listener/forward, or Iran result has been established.

Reference for UCG source-specific forwarding: https://help.ui.com/hc/en-us/articles/235723207-UniFi-Gateway-Port-Forwarding
Reference for service IP filtering: https://www.freedesktop.org/software/systemd/man/257/systemd.resource-control.html
