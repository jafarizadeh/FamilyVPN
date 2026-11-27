# Scripts

`validate_evidence.py` validates sanitized Phase 01 status-only JSON offline. Schema v2 separates iOS/Android observations, candidate readiness and final all-three acceptance; v1 requires an intentional migration. See [Phase 01](../docs/phase-01.md) for usage, exit codes, migration and the operator checklist. It makes no configuration changes or network requests.

`xray_loopback_lab.py` is an optional temporary smoke test on the dedicated Pi, with the installed Xray binary. It uses generated ephemeral credentials and loopback-only listeners to test authentication, one blocked local IPv4 canary, and an HTTPS request to example.com. It does not edit the installed server config or start the permanent service. It is not a production encrypted-tunnel or isolation certification. Run only on the authorized dedicated Pi; requires Python 3, Xray, curl, and outbound internet access.


`egress_isolation_lab.py` tests a prototype service-UID nftables policy in two disposable Linux network namespaces on the dedicated Pi. It requires root, iproute2, nftables, Python 3, and the existing unprivileged Xray service account. No default routes are created; tests use synthetic destinations. Run only on the authorized dedicated lab host. It tests private IPv4/IPv6 rejection and return traffic, not production firewall policy or DNS isolation.


`private_stage.py` deploys/removes the marked, dedicated private TLS staging service on the authorized test Pi. `verify_private_stage.py` exercises the actual private-stage service with temporary local clients and no credential output. Both perform live operations and have no dry-run mode. Do not execute them for a repository review; use the [offline tests](../tests/README.md). See [Phase 04 private stage](../docs/phase-04-private-stage.md) for the unresolved cleanup/ownership and deployment gates. A removal marker alone does not prove ownership of the units or firewall table.


`check_private_stage.py` is a read-only private-stage policy audit. On the dedicated Pi, provide the intended private Ethernet listen address and LAN subnet as --listen and --lan. It compares the current stage nftables rules and selected Xray policy fields with the expected policy and a fresh observed WAN IPv4. It emits only sanitized status and does not install, repair, stop or restart anything. A PASS is a snapshot, not continuous enforcement.


`guard_private_stage.py` implements a startup preflight and stop-only periodic safety check. `install_stage_guard.py` installs or removes the dedicated systemd units and startup drop-in on the authorized Pi, using the sibling source files. Run only as root with explicit private listen address and LAN; the timer is started but not boot-enabled. Removal stops the stage and keeps its firewall. The guard never repairs rules or restarts the stage. See the Phase 04 documentation for limitations and the required removal order.


The private stage now requires a separately provisioned, unprivileged familyvpn-stage system account and primary group. The operator must provision that account on the dedicated Pi before running a fresh deployment; the scripts do not create system accounts. Older deployments require a protected, coordinated migration before using the revised audit or verifier.


`mobile_client_profile.py` is a pure renderer of candidate private-stage sing-box profiles, with a single authenticated TLS outbound and no direct fallback. `singbox_interop_lab.py` is a root-only operator test on the dedicated Pi that reads the protected stage profile in place, downloads a pinned and digest-checked upstream ARM64 binary to a temporary directory, and runs loopback-only tests as a non-root user. It checks both candidate configurations and real TCP/UDP interoperability and negative trust/authentication controls; it is not a phone test. Do not export the current stage test credential.


`enroll_mobile_lab.py` is a root-only, private-stage maintenance utility for two allowlisted owner-phone lab identities. It performs enroll/revoke operations with protected registry, pre-change config copy, stage restart, positive/negative client probes and attempted rollback. It is not a production credential API. Do not run it concurrently with unrelated service maintenance. Current profiles and protected recovery copies live outside Git. The historical `stage_revocation_lab.py` expects the original one-client state and is no longer suitable for the enrolled stage.


`prepare_external_pilot.py` prepares a separate inactive owner-only pilot on the dedicated Pi, with a dedicated service account, independent 48-hour TLS material, protected profile, source-limited firewall and bounded service unit. It does not start the pilot or change routers. The admission marker is intentionally absent. `pilot_ingress_lab.py` tests the rule template in disposable namespaces without external routes. Complete runtime admission and verify current endpoints before any forwarding; see phase-05-external-pilot.md.


`certificate_rotation_lab.py` and `source_independent_auth_lab.py` are non-root, loopback-only engineering tests on the dedicated Pi. They use ephemeral certificates, keys and identities; the tests send ordinary HTTPS probes. `production_client_profile.py` is a pure synthetic candidate renderer for a future owner-controlled DNS hostname and publicly trusted TLS. These are not public deployment scripts. See [production transition labs](../docs/production-transition-labs.md).
