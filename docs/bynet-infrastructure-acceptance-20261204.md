# ByNet infrastructure acceptance checkpoint — 2026-12-04

Scope: existing domain, HTTPS gateway, DNS and maintenance infrastructure. This is not a release approval for the VPN or user applications.

| Check | Result | Evidence / limitation |
|---|---|---|
| Domain ownership / renewal | Observed previously | Owner registered the domain; confirm MFA and recovery locally in the registrar account. |
| Public DNS and DNSSEC | PASS | Both independent validating recursive resolvers returned authenticated answers (AD); parent DS observed. |
| Dynamic DNS | PARTIAL | Configured daemon active; observed matching DNS. Actual WAN address change, outage recovery and dynamic egress-deny refresh not exercised. |
| DNS backup | PARTIAL | Private, mode-0600 public-record snapshot (38 queries) on development desktop; not a full zone export. |
| Public HTTPS and TLS | PASS | From inside the home network, HTTP 200 and system trust validated; wrong hostname rejected. Earlier physical phone cellular access observed. |
| Public authorization boundary | PASS | Unauthenticated status 401, public admin route 404, top-level cross-site shell 200, cross-site API 403. These are route checks, not a penetration test. |
| TLS renewal command | PASS (no-op) | Staging dry run previously passed; actual service invocation succeeded without issuance because certificate remains valid. Existing VPN and gateway processes unchanged. |
| Automatic TLS renewal | CONFIGURED | Timer enabled and active; actual future certificate rotation still pending. Hook scope is public HTTPS gateway only. |
| Monitoring | PASS | Periodic timer active; health OK. Isolated real host sequence healthy → synthetic invalid DNS → recovery, with separate state; no live service stopped. |
| Delivery of owner notifications | NOT TESTED | Journal/state only; independent owner delivery and delivery-failure testing pending. |
| Startup persistence | CONFIGURED | Gateway enablement added without restart after dependency and unit verification. Full reboot not tested. Rollback: disable gateway unit without --now. |
| Runtime state integrity | PASS (read-only snapshot) | SQLite quick_check returned ok; two nonrevoked profiles had open first-use timed epochs, no registered traffic, no fault/uncertainty. |
| Domain-based VPN profile migration | BLOCKED | No runtime restart until accounting safety and policy impact are addressed. Existing private-CA transport preserved. |
| Real external mobile VPN | NOT TESTED for new profiles | Separate physical Android/iOS, cellular/Wi-Fi, TCP/UDP/DNS, IPv4/IPv6 leak, reconnection, cutoff and performance acceptance required. |
| 20-device capacity | LAB ONLY | Earlier isolated low-load TCP/UDP tests passed; not a sustained field-load result. |

Regression run on development desktop: 15 system-TLS, 13 certificate deployment,
11 certificate bundle and 18 domain-profile tests (57 total), all passed.
Six separate live HTTPS checks passed. Monitor failure/recovery evidence and
gateway boot rollback metadata are retained privately on the Pi.

No credential, private IP, real public IP, device label, subscription token or
private key is included here. Do not copy real profiles or credential-bearing
databases into public reports. No new public name, port or router/firewall
change was made in this checkpoint.

## Open maintenance risk

An ordinary last counter sample before stopping an Xray worker is not a final
data-path fence. Existing conservative accounting may reserve unknown quota
headroom or mark an unactivated first-use timed policy uncertain. A read-only
snapshot alone cannot authorize a restart; admission can race with the check.
Keep production runtime and the independent legacy trial untouched until a
reviewed safe migration procedure exists. Never clear faults, manufacture
usage, or reset a user's quota without explicit authorization.

## Owner steps (when needed)

Verify registrar MFA/recovery and rotate previously shared API credentials
through a safe, scoped local workflow; choose an alert destination; perform
the external phone acceptance with existing test profiles. Domain monitoring
and renewal scheduling continue independently of this chat. No live WAN change
or reboot has been induced for this checkpoint.
