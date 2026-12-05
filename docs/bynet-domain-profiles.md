# ByNet DNS endpoint profiles (staged support)

The ByNet profile layer can use a DNS name to connect to the VPN and can use
system certificate trust for a publicly trusted server certificate. Domain
profiles target the registered **sing-box Core 1.14.7** client on Android or iOS.
The backend refuses a domain profile for a different registered core. Existing
IPv4/private-CA profiles and their settings fingerprints retain their behavior.

This is source-level staged support. Existing private pilot settings, certificates
and the external-trial renderer are unchanged. A private pilot needs a separate
operator-controlled TLS migration before using system trust. Offline rendering
and configuration checks do not prove phone routing, certificate deployment,
resolver reachability or connectivity on a particular network.

## Runtime settings contract

| Setting | Meaning |
| --- | --- |
| `server` | Required validated public IPv4. It remains the home-address security exclusion used by client and server egress rules, including when a DNS endpoint is present. It is the connection address when `connect_endpoint` is omitted. |
| `connect_endpoint` | Optional canonical lowercase ASCII FQDN used only as the VPN connection target. Omit for legacy IPv4 behavior. An explicit JSON null, an IP address, a URL, a port or a private/special-use suffix is rejected. |
| `server_name` | Required TLS certificate verification name and SNI. It is independent of the connection target and must be a strict FQDN. Private-CA mode retains private certificate names; system mode requires a public DNS name. |
| `tls_trust` | `private_ca` by default, or explicitly `system`. No insecure/disabled trust option exists. |
| `ca_file` | Required for `private_ca`; must be absent for `system`. System mode stores no private CA PEM in Settings and embeds no private CA in the VPN outbound. |
| `certificate_file`, `key_file` | Existing protected server certificate and key inputs remain required in either trust mode. System mode requires a valid publicly trusted leaf/full chain and matching key at runtime. |

The remaining existing fields, port ranges, exact Xray version pin, protected file
checks and optional HTTPS subscription base URL are unchanged. Relative file
paths remain relative to the runtime settings file.

Illustrative additional settings only:

```json
{
  "connect_endpoint": "vpn.example.com",
  "server_name": "vpn.example.com",
  "tls_trust": "system"
}
```

This fragment is not a complete runtime configuration. The required numeric
`server`, other runtime fields and real certificate material are supplied only
through the operator's protected settings. Remove `ca_file` when selecting
system trust. To keep private trust with a DNS endpoint, retain `ca_file` and
select `private_ca`. DNS ownership and certificate issuance are separate
operational requirements; hostname syntax validation cannot establish them.

For `system`, the emitted profile explicitly selects the system X.509 store and
keeps `tls.enabled: true`, `tls.insecure: false`, the explicit certificate name
and a minimum TLS version of 1.2. A missing, expired, wrong-name or untrusted
certificate must fail the connection; the renderer never retries insecurely.
Mobile and server system stores may differ, so validate the full chain on both
actual mobile apps as well as the server runtime.

The settings fingerprint includes the DNS endpoint and trust choice. Changing
either requires a fresh runtime acknowledgement before the backend publishes a
profile. Omitting both new fields preserves the previous legacy fingerprint.
Profiles still use the registered device credential and leased server port, and
policy is rechecked after certificate validation.

## DNS and traffic policy

The profile has one VPN outbound, `bynet`. Its optional
`domain_resolver` selects `dns-bootstrap` with an IPv4-only lookup. The bootstrap
resolver uses a numeric HTTPS DNS server with verified TLS and no tunnel
detour. Ordinary application DNS uses `dns-tunnel`, explicitly detoured
through `bynet`. Port 53 is intercepted into that DNS policy; private
destinations and the configured numeric home address are denied by default.
Other permitted application traffic uses the `bynet` final route.

The default standalone renderer and legacy profiles have no direct fallback.
For registered system-trust profiles whose connection name, TLS verification
name and exact public HTTPS subscription origin agree, the delivery API enables
a narrowly scoped portal exception. DNS for that exact hostname uses the
existing bootstrap resolver. The deployed endpoint-only revision routes TCP
port 443 at the exact configured public IPv4 to the direct portal outbound.
The actual destination is pinned to that address and port. The revision
removes the previous TLS-sniffer and hostname-routing dependency. This also
means any TCP/443 traffic to that single public gateway address takes the
direct path; it does not mean all traffic with that hostname or all ports at
the home address are direct. The deployment assumes this endpoint is dedicated
to the public ByNet gateway; its TLS/Host, route and authentication boundaries
remain enforced. No UDP exception, private-network destination exception,
system-level route exclusion or default direct fallback is introduced.
The existing private/address and IPv6 reject rules are retained.

The deliberate portal DNS query and connection do not traverse the VPN
transport. This is not a claim of zero outside-tunnel network activity.
An unavailable VPN does not enable direct routing to other application sites.
The exception depends on the configured public IPv4 remaining current and
the device routing traffic into the engine. If the address changes, a reviewed
address/configuration update and profile refresh may be required.
The existing WAN protection is not weakened. No change to a transport
fingerprint, identity, quota, validity or runtime configuration is needed
for this delivery-only change when the configured public address is current.
The endpoint-only revision was activated with operator approval at 17:18 CET
on 2026-12-04. See bynet-portal-tun-review-20261204.md. Real iOS acceptance
and explicit refresh of existing phone configurations remain required.

Android retains the existing `auto_detect_interface` socket-protection option;
the iOS profile retains its existing TUN options. Operating-system VPN lifecycle
and routing behavior still need physical-device validation.

## Dynamic DNS does not refresh home-address exclusions

**A changed home IPv4 still requires an explicit security update.** A hostname can
resolve to a new address while the required numeric `server` and host firewall
deny rules still reference the old address. This change does not implement DNS
ownership checks, endpoint-to-home-IP matching, host egress deny refresh, or a
safe dynamic-update coordinator. Do not treat successful DNS resolution as
proof that the home-network protection has followed an IP change.

Before using a changed endpoint address, the operator must refresh the numeric
security setting and the relevant host/server exclusions using the established
reviewed deployment process, then validate the resulting rules. No renderer
silently replaces the numeric setting with a hostname or alters live rules.

## Offline validation and remaining gates

Run the synthetic suite from the repository:

```sh
python3 -m unittest discover -s tests -p 'test_bynet_domain_profiles.py'
```

The tests cover resolver dependency cycles, exclusive bootstrap references,
absence of application direct fallback, TLS verification, legacy output and
fingerprint compatibility, hostile hostname input, settings loading, numeric
home-address requirements, version gating, and policy rechecks. Test certificates
and credentials are generated or fixed synthetic data; no real client profiles
are read. Documentation-range addresses are accepted only inside an explicit
test mock of their global-address classification.

Before operational use, check synthetic Android and iOS output with the actual
1.14.7 core; validate runtime system-trust/full-chain checks; then separately
validate the real certificate, endpoint resolution, tunnel failure behavior and
IPv4/IPv6/DNS routing on each phone. These are distinct from source tests.

## Primary schema references

Reviewed against the current official sing-box documentation on 2026-12-03:

- [Dial Fields: domain_resolver](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver)
  describes endpoint-specific resolution and the 1.14 removal of legacy outbound
  DNS rule matching.
- [HTTPS DNS server](https://sing-box.sagernet.org/configuration/dns/server/https/)
  documents the new `type: https` format and its direct dialer default; application
  DNS must therefore retain an explicit VPN detour.
- [TLS](https://sing-box.sagernet.org/configuration/shared/tls/)
  defines verified server names and the insecure flag.
- [Certificate store](https://sing-box.sagernet.org/configuration/certificate/)
  defines the system trusted CA store.
- [1.14 DNS migration](https://sing-box.sagernet.org/migration/#migrate-independent-dns-cache)
  removes the deprecated independent-cache field; the new profile does not emit it.

The rolling documentation includes features newer than 1.14.7. This extension
uses the documented 1.12+ DNS server/dialer schema and does not adopt newer
1.15-only fields. A configuration check against the pinned core remains required.

## Managed endpoint A/B trial

The administrator can create a direct-IP trial or switch an existing account's delivery mode without changing its transport, allowance or validity. The mode is stored in compatible metadata. Default accounts continue to receive the previous profile. See bynet-managed-endpoint-mode-20261204.md for the exact contract, test evidence, activation and remaining foreign-network checks.
