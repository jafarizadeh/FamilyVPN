# Phase 05 — Private mobile-client preparation (2026-11-27)

## Verified interoperability

The existing dedicated Raspberry Pi Xray VLESS/TLS private stage was healthy before and after testing. The operator obtained the stable upstream sing-box 1.14.5 ARM64 release and verified the archive against the SHA-256 digest advertised by the official GitHub release API. The binary and test configurations were temporary, with the client running under the existing non-root authorized lab account. Neither a new system package nor a new listener outside loopback was installed.

The core accepted both Android and iOS candidate configurations. A temporary SOCKS inbound using the same VLESS/TLS outbound successfully transported HTTPS and a UDP DNS query through the real private Xray stage. An unrelated CA, wrong server hostname and unknown client UUID were each rejected; successful requests through the valid profile provided positive controls. All temporary sing-box processes and lab directories were checked as removed afterward. The existing service, guard, firewall and SSH stayed healthy.

All 62 offline tests passed in normal and optimized Python. The renderer accepts only the exact existing private-stage profile schema, RFC1918 address, expected stage port and name, a valid version-4 UUID, and a parsed single PEM certificate. It produces a fresh config without writing or exporting credentials. It never disables certificate verification and does not create a direct fallback outbound. The generated mobile TUN variants are candidates, not demonstrated OS behavior.

## Owner-phone enrollment checkpoint (2026-11-27)

Two independent private-stage lab credentials have now been provisioned: owner-android and owner-ios. The original owner-test credential was preserved. The root-only enrollment utility validates the dedicated service identity, the existing firewall policy, current observed WAN, TLS certificate lifetime, protected registry and exact server client set before changing anything. It serializes its own operations using a local lock. Each operation validates a candidate config, restarts only the private stage, tests the original and currently enrolled credentials, and checks policy before recording a successful change. Failure attempts to restore the original config and registry; if restoration fails the utility attempts a confirmed stage stop and retains recovery files. Abrupt process termination or concurrent unrelated maintenance is not a tested atomic recovery case.

Observed live sequence: enroll Android, enroll iOS, revoke Android, and re-enroll Android with a fresh identifier. All four operations passed. The removed Android identifier was rejected on a new connection while the original and iOS clients remained usable. Final server state has three distinct authorized credentials. Each final mobile profile matched its registered identity and was accepted by the pinned sing-box 1.14.5 core configuration checker. The two actual profiles were copied via authenticated SSH to the authorized Ubuntu owner's private local directory with directory mode 0700 and file mode 0600, and their copied bytes were checked. No secret values were printed or committed. No file has been imported into a physical phone yet.

The phone registry and current profiles are held on the dedicated Pi under /var/lib/familyvpn-mobile-lab. Recovery copies are root-only and may contain revoked credentials: never restore an old server config without reconciling current authorized identities. A revocation does not erase copies already distributed; remove stale owner copies and distribute only a current reissued profile. The old one-client-only stage_revocation_lab.py remains a historical pre-enrollment test and must not be run on this three-client state.

The Ubuntu copies are in ~/.local/share/familyvpn/mobile-test, outside Git. Access only on the authorized owner's computer. Use the matching file for each phone and a private transfer method. Both currently address the internal Flint LAN, not a WAN endpoint. Each profile is a bearer secret with embedded private-stage CA trust. The stage certificate expires on 2026-12-26 at 23:05 UTC. Do not install the CA device-wide or turn off TLS checks.

## First owner-phone test (not yet executed)

1. Use a maintained client that supports local sing-box JSON profiles and verified TLS. Candidate: official sing-box for Android (SFA) or sing-box for Apple platforms (the app-store name and actual core version must be verified on the phone). Hiddify also advertises VLESS and sing-box support, but importing this exact full configuration must be checked before use. Do not use a client that silently strips the certificate or adds a direct fallback.
2. Use the separately provisioned owner-android or owner-ios private-stage profile from the protected local directory. Transfer only over an authenticated private channel; never put it in Git, chat, public subscriptions, or shared logs. Transfer/import to a physical phone has not yet been performed.
3. Connect the owner phone to the Flint LAN and import the appropriate private-stage candidate as a local profile. Trust the embedded stage CA only within the client configuration; do not install the lab CA as a device-wide root or turn certificate verification off. The current endpoint is private and will not work over cellular.
4. Verify the app's actual installed core, authorization, TUN routing, DNS, IPv4/IPv6 and local-network isolation. Verify what happens with the app stopped, the tunnel interrupted, Wi-Fi toggled and the phone locked. Android always-on/block-without-VPN and Apple Include All Networks/Always On are OS/client-specific; verify actual behavior rather than assuming the profile guarantees it. iOS strict_route is not implemented by the official client according to its documentation, so the iOS candidate omits it.
5. Record independent results for each physical phone in the version-2 evidence schema. A Linux core configuration check is not a phone TUN, DNS leakage, call, or carrier test. Keep all such gates NOT_TESTED until observed.

## Production trust and network gates

The current private CA certificate is valid only until 2026-12-26 23:05 UTC, based on direct inspection of the Pi certificate. It is not a production certificate. For public use, prefer a publicly trusted certificate for an owner-controlled stable DNS name, with automated renewal and verified client hostname. DNS ownership/control is not yet established. An alternative supported by Let's Encrypt since January 2026 is a short-lived public IP certificate (160 hours), requiring successful address validation and automated renewal. Certbot support requires a compatible release and challenge setup; no ACME client or certificate was installed or issued by this checkpoint. Do not expose a challenge listener or the service until the owner-approved gateway backup, forwarding policy, independent containment and recovery plan are ready. A DNS or IP change must not lead to an unverified certificate, stale isolation policy or silent direct fallback.

The UCG's fresh full System Config Backup is still outstanding. Ubiquiti documents the supported Control Plane > Backups path and restricts management of cloud system backups to the console owner. Existing Network-only backups are not equivalent. The current periodic guard is not continuous fail-closed containment; it does not by itself authorize public exposure. The earlier AmneziaWG and REALITY experiments remain unresolved. No WAN forward, real phone profile distribution, or actual carrier test occurred.

## References (checked 2026-11-27)

- Official release: https://github.com/SagerNet/sing-box/releases/tag/v1.14.5
- Official client overview: https://sing-box.sagernet.org/clients/
- Local profiles: https://sing-box.sagernet.org/clients/general/
- Apple platform limitations: https://sing-box.sagernet.org/clients/apple/features/
- TLS configuration: https://sing-box.sagernet.org/configuration/shared/tls/
- Hiddify client support: https://hiddify.com/app/How-to-install-Hiddify-app/
- Let's Encrypt IP certificates: https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/
- Certbot guidance: https://letsencrypt.org/2026/03/11/shorter-certs-certbot/
- UniFi backup documentation: https://help.ui.com/hc/en-us/articles/360008976393-Backups-and-Migration-in-UniFi
