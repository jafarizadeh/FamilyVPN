# Phase 04 — Private Xray stage

Earlier operator records describe a separate VLESS/TLS systemd service deployed on the dedicated Raspberry Pi. The stage configuration restricts it to the Flint-side private Ethernet interface, uses a temporary private CA and one test-client identifier, and does not enable boot startup. Its configuration and credentials remain outside Git. The records report that the earlier installed xray.service was left inactive and unchanged, with no public port forward or router configuration change.

The 2026-11-27 review used only repository source, synthetic inputs, mocks and temporary files. It did not inspect a device, account, credential, installed configuration or current network state. Public deployment remains blocked by the findings below; earlier operational observations are not fresh validation of this revision.

## Operator workflow

- These scripts perform live operations and have no dry-run mode. Development agents must use the offline tests. Later operator execution requires explicit authorization, an inspected backup, a reviewed rollback plan, and management-access checks.
- Deployment/removal: scripts/private_stage.py, root only, on the dedicated Pi. Inputs must describe an RFC1918 Ethernet host in a strict /24 to /30 subnet on eth0. The script refuses existing stage paths (including dangling symlinks) and an active original Xray service. The --remove marker is only a prerequisite: ownership and failure-safe removal are incomplete, as detailed below.
- Verification: scripts/verify_private_stage.py, root only, on the dedicated Pi. It reads the protected stage profile, starts temporary loopback SOCKS clients and a canary, and makes internet requests. No real mobile profile is exported. It is not an offline test.
- Stage and firewall units: familyvpn-stage.service and familyvpn-stage-firewall.service. Unit dependencies order their lifecycle, but do not monitor the actual nftables rules. Work affecting either the shared Xray UID or host firewall requires the stage to be stopped and its exit confirmed first.
- The temporary private CA is not installed in system trust. Its signing key is removed after signing. The stage certificate expires after 30 days; it is not a public production certificate. Keep the owner-test profile and server key protected; do not share the test profile.
- The host firewall prototype blocks Xray-UID connections to the listed IPv4 ranges and one observed WAN IPv4, rejects new outbound IPv6 from that UID, and allows established replies. The effect covers every process using that UID. The follow-up dedicated-account migration below validates a distinct account and group; it does not establish isolation from an adversarial privileged process. Client-device DNS and IPv6 traffic are outside this server-side rule set.

## Observed results

The earlier operator records report that the initial stage failed configuration validation because the restrictive umask prevented the service group from traversing the configuration directory. Full cleanup and a permission correction resolved this. They report that the resulting stage and repeated fresh deployment passed:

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

The verifier automates TCP/UDP, invalid-ID/hostname and IPv4-loopback checks. The IPv6 canary, Flint certificate check, Wi-Fi ingress, removal and management-access observations above were separate operator checks; they are not implemented by this verifier or repeated by the offline unit tests.

## Offline review — unresolved findings

Severity describes the consequence if this prototype is used as the basis of public deployment. All fixes in this section are proposals; no forwarding, firewall redesign, account provisioning or live deployment was implemented.

1. **High — cleanup can remove isolation while the service is still running.** In [cleanup()](../scripts/private_stage.py), both stop commands use `check=False`, followed by firewall deletion and file removal without confirming process exit. An offline mock returning failure for the Xray stop still reached firewall deletion and removed the temporary stage and unit files. A fixed marker string does not establish ownership of either unit or the table; concurrent runs or replaced resources can cause deletion of something this invocation did not create. Directory creation/chown/chmod also precede the rollback `try`, and a missing/partially written marker or cleanup exception can strand files or mask the original error. **Proposed fix:** serialize stage operations, record resources actually created, validate root ownership/type and expected resource identity before deletion, and confirm the service and its processes have exited before touching isolation. On uncertainty, retain firewall rules and protected recovery metadata and report failure. Add mocked stop/timeout/permission/partial-creation and ownership-change cases before changing this lifecycle.

2. **High — an active firewall unit does not prove active isolation.** The generated firewall unit is `Type=oneshot` with `RemainAfterExit=yes`. `Requires`/`BindsTo`/`After` respond to unit state, not an external table deletion, rule replacement or host firewall reload. A stage restart can therefore reuse an apparently active firewall unit whose rules no longer exist. The verifier only checks that a table of the right name exists, not its expected hooks, UID or rules. **Proposed fix:** agree on a single owner for the stage table and coordinate every supported firewall lifecycle with a confirmed stage stop, validated policy installation, then stage start. Require effective-policy validation before starting. A polling monitor alone leaves a gap; continuous fail-closed behavior needs a reviewed lifecycle or containment design and isolated failure-injection tests before any exposure. Do not flush or replace the host ruleset to implement this.

3. **High — the WAN deny address becomes stale.** [private_stage.py](../scripts/private_stage.py) reads one IPv4 address from an external trace during initial creation, then embeds that /32 in both proxy and nftables policies. No age, refresh, restart check or change detection exists. A later WAN change or another home public address can leave a path to home services through public-address hairpin routing where that routing is supported. The external trace alone also does not establish the full set of home endpoints. **Proposed fix:** define an operator-verified home endpoint inventory and freshness policy, reconcile both deny policies from the same input before startup and after address changes, and keep the stage stopped when freshness is unknown. Test address changes and update failure with synthetic values first; later operator tests must cover actual hairpin behavior. Do not store operational addresses in Git.

4. **High — DNS and IPv6 policy is incomplete for phones.** Xray's `UseIPv4`, `ForceIPv4` and UID IPv6 rejection concern server traffic. They do not control an iOS/Android client's DNS, split tunneling, native IPv6 or fallback when the tunnel fails. Configuring two DNS resolver addresses does not constrain arbitrary client DNS destinations or establish encrypted DNS. One successful SOCKS UDP A query proves forwarding only. **Proposed fix:** choose and document the supported clients' DNS path, resolver/fallback policy, and whether IPv6 is securely tunneled or blocked on each client. Prepare tests for A/AAAA, private DNS answers/rebinding, IPv4-mapped IPv6, local and home-global IPv6 destinations, resolver/tunnel failure and reconnection. Phone capture/observation and real dual-stack tests remain operator work; do not disable host IPv6 or alter existing home DNS as a shortcut.

5. **High — production client trust and revocation are undefined.** The stage has one UUID bearer credential and a 30-day server certificate. TLS authenticates the server; this is not mutual TLS or per-device credential management. The CA signing key is removed, and there is no renewal or lost-device revocation workflow. [verify_private_stage.py](../scripts/verify_private_stage.py) checks a wrong hostname and an unknown ID, but not an unrelated CA, expiry, removal of a previously valid ID or termination of already-established sessions. **Proposed fix:** select maintained clients with hostname/certificate verification enabled and a deliberate trust-distribution mechanism, without broadly installing the lab CA. Issue a unique credential per device and define protected provisioning, expiry/rotation and revocation. Demonstrate that revocation blocks reconnects and handles existing sessions while another device remains usable. Confirm supported trust behavior against the actual selected Xray/client versions; rendered JSON is not proof of it.

6. **High — shared service-account assumptions can affect unrelated services.** The script resolves the existing `xray` account and gates only on `xray.service` being active. It does not reject UID 0, establish exclusive use of the UID, or prevent another unit/manual process from using it later. All such processes inherit the UID firewall restrictions and can share group-readable stage key material. **Proposed fix:** require an operator-provisioned, dedicated, unprivileged service identity; reject root and validate the UID/GID, file permissions and account use before staging. Coordinate any account change with the existing service; this review did not inspect or create accounts.

7. **Medium — negative probe results are not specific failure evidence.** A nonzero curl/runuser result is accepted as a rejection, so an outage, process failure or execution error can resemble successful isolation or authentication rejection. The earlier successful HTTPS request is not a control for every later probe. Temporary client processes also run as the root verifier, and its unauthenticated SOCKS ports are available to other local users while open. **Proposed fix:** use controlled canaries and positive controls around negative probes, check client/service health, distinguish test errors from observed rejections with sanitized evidence, and design a least-privilege probe runner. Keep the existing LAN-only ingress scope; a public forward is not a readiness test.

The existing validation sequence is useful: hostname/certificate verification, Xray config tests as the service user and at service startup, nftables syntax checking, and systemd unit verification. Exclusive file creation and restrictive intended modes also reduce accidental overwrite/exposure. These are not effective-policy or readiness checks: `systemctl is-active` does not prove a usable listener, and lookup errors are sometimes treated as absence (for example, any nonzero table-list result). The verifier also trusts its profile JSON without checking schema, ownership/mode or symlinks. A future small hardening change should distinguish preflight errors from confirmed absence and validate the protected profile before use, with sanitized errors and synthetic malformed-input tests.

## Changes and offline validation

- Extracted pure network validation with sanitized errors; existing RFC1918, host, prefix and interface restrictions remain. Existing-path refusal now includes dangling symlinks, preventing that specific preflight collision from reaching rollback.
- Extracted the temporary client renderer for inspection without reading a profile or starting a process. Replaced verifier `assert` checks with explicit runtime checks, so `python -O` cannot remove preconditions, network-test calls or protocol checks. Generated transport and firewall policy are unchanged.
- Added synthetic tests for validation boundaries, path/marker refusal, loopback/TLS rendering, verifier preconditions, config-test failure, stream EOF and mocked process cleanup. Run `python3 -m unittest discover -s tests -v` and `python3 -O -m unittest discover -s tests -v` from the repository root. These tests do not execute Xray, systemd, nftables, curl or OpenSSL and do not establish runtime support for the rendered settings.

## Follow-up stop-safety change (2026-11-27)

The cleanup implementation now stops the stage and checks the systemd load/active state, main/control PID, and the service cgroup when present before proceeding to stop the firewall. Stop failures and incomplete or ambiguous state retain isolation and recovery files. Six additional mocked tests exercise these conditions. Both normal and optimized Python runs passed all 33 offline tests.

Operator validation on the actual dedicated Pi confirmed successful service exit, an active dedicated firewall and existing stage table during the stop, continued SSH, successful stage restart and listener readiness, and the optimized verifier's authenticated TLS/TCP, UDP DNS, private IPv4 canary, invalid ID and wrong-hostname checks.

The stop-failure cases were mocked; no deliberate stop failure or rule deletion was induced on the actual host. This does not establish ownership or serialization of every cleanup resource, continuous firewall integrity, safe behavior under arbitrary host firewall replacement, or WAN freshness. These are still public-deployment gates. No public forwarding was configured.

## Point-in-time policy audit (2026-11-27)

Added scripts/check_private_stage.py, a root-only read-only audit of the currently deployed private stage. It compares the actual nftables table, chain definitions and ordered rule expressions against the intended private-stage policy; only runtime handles and semantically equivalent IPv4 prefix-set representations are normalized. It checks the server configuration's listener, private/WAN deny set, IPv6 rejection, outbound types and server DNS settings. It obtains a fresh IPv4 observation via the dedicated Ethernet path. Failures produce a sanitized FAIL and a nonzero exit status. No firewall, service, or router settings are changed.

The dedicated Pi passed the check in normal and optimized Python. A separate operator inspection confirmed the current public IPv4 observation matches the UCG WAN interface address. Eight synthetic tests cover missing, extra and reordered rules, altered chains, changed WAN address, incorrect UID, altered proxy rules and invalid WAN observations. All 41 offline tests passed in both Python modes.

This is deliberately a point-in-time audit. It does not stop a running service automatically, continuously detect changes, inspect all host/gateway tables, establish every public home endpoint, prove real phone DNS/IPv6 behavior, or authorize forwarding. The existing private-only listener remains unchanged. Continuous containment and WAN freshness handling still require failure-injection tests and review.

## Private-stage startup and periodic guard (2026-11-27)

The dedicated Pi now has a stop-only policy guard installed using scripts/install_stage_guard.py. The guard is intentionally private-stage-only. The installer copies three root-owned Python modules into a dedicated directory, records file digests in a local manifest, creates a separate oneshot guard unit and timer, and adds a startup-check drop-in to the existing stage unit. No router or nftables rule is changed by the installer. The timer is active for this boot only; neither the stage nor its timer is enabled for boot startup.

The stage startup preflight checks the active firewall and current observed WAN before Xray starts. A periodic check runs about 30 seconds after the previous check completes. When the running stage has an unexpected policy or a check errors, the guard tries to stop only the stage and confirm its exit; it retains the firewall and never automatically starts the stage. A failed external IP observation can stop the private stage even during an unrelated connectivity outage. The guard emits sanitized results; the WAN observation uses an external HTTPS endpoint. The operator must review any changed WAN/policy and manually start the service after a valid preflight.

Observed private-stage tests:
- A deliberately incorrect expected private address made the runtime monitor stop Xray while the firewall, SSH and management path remained active. No actual WAN address or firewall rule was altered.
- The same incorrect expected address failed the standalone startup preflight; the correctly configured guard skipped the stopped service without restarting it. Manual stage start passed the real systemd preflight and restored the listener.
- Removing the guard stopped the stage, removed its owned files and drop-in, and retained the firewall and SSH. Fresh installation and stage restart passed, as did subsequent TCP/UDP, authentication and private-canary checks.

All 52 offline tests pass in both regular and optimized Python. This is periodic detection with a stop response, not continuous fail-closed network containment: between checks, on guard execution failure, or on a privileged external modification there may be an exposure window. This does not establish safe operation under actual firewall flush, real WAN change or public/mobile deployment. Do not open a public forward on the strength of these tests. The guard checks selected on-disk Xray policy fields and the actual stage table; it is not proof of all effective system or router policies.

Before removing the whole private stage, remove the guard using the installer with --remove; it leaves the stage stopped and the dedicated firewall intact. Only then use the stage's own reviewed removal procedure. To change the guard, remove and reinstall it in an authorized maintenance window; it is not an unattended updater.

## Dedicated service identity (2026-11-27)

The original prototype used the existing Xray system account. The private stage now requires its own explicitly provisioned system account and group, both named familyvpn-stage. The deployment refuses root UID/GID, interactive shells, a home directory other than /nonexistent, shared primary UID/GID, and supplementary group overlap. The runtime audit also checks the service unit identity and all four UID/GID values of the active main process.

On the dedicated Pi, the operator created the non-login account, kept the existing Xray service and its configuration unchanged, and made a protected local configuration backup before migration. The guard was removed using its existing manifest, Xray exit was confirmed, and its dedicated firewall was stopped before changing the UID matches. Only the private stage unit, its dedicated policy, and the group of its protected files were changed. The stage configuration, client identifier, CA and server certificate/key bytes were preserved. The revised guard was reinstalled and the private service restarted. No router settings were changed.

Observed tests after migration:
- New service identity and live firewall audit pass; guard timer, stage, firewall and SSH are active. Original Xray remains inactive, with unchanged unit and config.
- The old Xray account cannot read the new stage config or server key. The stage account cannot read the original Xray config.
- A local canary is reachable under the old account but rejected under the dedicated stage account.
- Authenticated TLS/TCP, UDP DNS, invalid-client and wrong-hostname rejection, two parallel client requests and client revocation pass.
- All 55 offline unit tests pass in both regular and optimized Python.

For a fresh dedicated test Pi, the operator must first provision the named account and private primary group, without creating a home or granting login/administrator access. The deployment code deliberately does not create/delete operating-system accounts. Existing stages using the old identity must be migrated only in an authorized maintenance window after making a protected backup, stopping the guard/stage/firewall in order and validating ownership, the updated UID policy and configuration before restarting.

This closes the shared-account issue for the observed private deployment, not the continuous-isolation, public endpoint inventory or mobile DNS/IPv6 gates. The guard remains periodic and not boot-enabled. No new external forwarding or mobile profile distribution was performed.

## Remaining deployment gates

1. Resolve the high-severity review findings with small reviewed changes and isolated failure tests. Retain the current private-only scope throughout that work.
2. Select the actual mobile-compatible production transport, per-device credentials, verified trust, revocation and DNS/IPv6 configuration. The temporary CA is a lab mechanism, not a recommendation to install a private root CA on family phones.
3. Obtain a fresh supported gateway backup and review ownership, service/firewall lifecycle, fresh endpoint isolation and rollback. Only a later explicitly authorized operator task may consider forwarding or deployment, with management access preserved and post-change checks.
4. Verify the owner device outside the home, real WAN changes and hairpin paths, firewall restart/reboot failure behavior, DNS/IPv4/IPv6 isolation, certificate failure, revocation and reconnection.
5. Test both phone platforms on the intended mobile network and real bidirectional audio/video. None of these external or device results is supplied by this offline review.

AmneziaWG on Flint is still blocked by the previously observed isolated kernel-test failure. This stage does not diagnose or resolve that issue. Do not repeat the failing kernel experiment on a live router.
