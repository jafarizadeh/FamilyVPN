# Router isolation: ordered migration gate (2026-12-04)

Status: read-only path inspection complete; persistent isolation not applied.

## Observed evidence

- The UCG has one global IPv4 interface. Its three current destination-NAT
  rules all forward to the downstream Flint router. They use dynamic address
  sets and do not restrict the input interface or source to external clients.
- A TLS-verified connection initiated from Pi data-side Ethernet to the
  production public HTTPS hostname succeeded.
- While that controlled connection was open, a filtered UCG conntrack query
  observed an established flow whose original source was Flint WAN and
  original destination was the current home public IPv4. Its reply tuple
  identified the translated Flint destination and HTTPS backend port.
- The router therefore sees Flint's NAT identity, not the per-process Pi UID.
  A policy scoped only to the Pi LAN address cannot reliably match at UCG.
- No router rule or live VPN setting was changed by these observations.

## Persistent configuration gate

Use the UniFi controller-supported policy interface, not ad-hoc shell rules.
The owner should create/download a system configuration backup and retain it
privately. Do not copy backup contents or administrator credentials into the
development repository.

First review a narrowly scoped IPv4 block policy for new connections in the
Internal-to-Internal direction whose source and translated destination are
both the Flint WAN address. Do not edit the existing port forwards, change
WAN addressing, move VLANs, or block the entire Flint source to External.
Confirm actual zone classification, rule precedence and conntrack behavior
on the installed version before saving or treating the policy as effective.

This is only the first isolation policy. The Gateway zone and any additional
local zone/route must also be assessed; preserve necessary DHCP/DNS and
return traffic. A new-state-only rule does not retroactively close existing
reflected flows. Verify that no pre-existing reflected session remains.
Never flush the entire conntrack table. Direct external access through the
old pilot and the HTTPS gateway must still work. Do not weaken existing
host rules or permit access merely because a single probe passed.

## Acceptance and rollback

1. Preserve the current controller backup and existing port-forward policy.
2. Apply only the reviewed new policy. Verify the generated rule scope and
   precedence with read-only inspection.
3. Repeat the source-bound data-side public-address HTTPS probe and verify
   the intended rule hit. Test normal public internet egress, Pi management,
   owner-side portal access, and independent external legacy-pilot access.
4. Review the Gateway-zone and other internal-zone paths and any traffic
   allowed by downstream Flint NAT. Validate after controller provisioning
   and an arranged real WAN-address change, not only against the old IP.
5. On unexpected impact, disable only the newly added policy and recheck
   the baseline. Do not restore an unrelated stale backup or change home
   addressing as a first response.
6. Keep domain Runtime activation gated until the isolation review and
   deployment validation pass. User previously authorized replacing the
   two unused test profiles; do not reset measured history or touch the
   independent legacy profile. No reissue has occurred at this checkpoint.

Official references:
- https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi
- https://help.ui.com/hc/en-us/articles/30202160464023-Hairpin-NAT-in-UniFi
- https://help.ui.com/hc/en-us/articles/360008976393-Backups-and-Migration-in-UniFi

The policy proposal is not evidence that the controller installed a rule
or that complete isolation has been achieved.
