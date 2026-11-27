# Production readiness and no-purchase test sequence

## Scope

This offline gate is an evidence checklist, not a network test or deployment authorization. Use one sanitized JSON document with schema_version 1 and every field declared by scripts/production_readiness.py. All values are exactly PASS, FAIL, or NOT_TESTED. Never put identifying data, endpoints, credentials, DNS tokens, raw logs or explanations in it. The operator is responsible for current, independent evidence supporting each PASS. Local experiments are not proof of actual carrier connectivity or continuous containment.

The CLI prints the fixed checklist, all three gate results and the selected gate. Exit 0 means the selected checklist is PASS, 1 means incomplete, 3 means at least one failure, 2 means invalid input. A complete valid document is required even for the narrower gate. The default gate is full_family_acceptance.

- bounded_external_pilot: all common and pilot requirements. The owner-only temporary test is not a permanent public service.
- public_persistent_service: all common and persistent requirements. A real, independently validated service with current endpoint, trusted TLS, controlled boot/recovery, identity and containment is required. No presumption that a prior restricted pilot passes this checklist.
- full_family_acceptance: all common, persistent, iOS and Android fields. Actual intended-carrier calls, reconnection, isolation and stability are necessary.

## Prioritized engineering sequence

1. Preserve the working LAN stage and both closed pilot forwards. Keep backups and an explicit rollback. Test protected service startup, failure handling and containment in disposable environments. In particular, test traffic to both private destinations and the home public DNAT/hairpin path as the simulated WAN address changes. Periodic monitoring alone leaves a detection window.
2. Keep the existing restricted temporary design for pre-purchase owner or family tests. Each approved session needs a fresh verified home address, fresh intended client's source, independent credential and properly trusted temporary TLS material. Verify rollback and actual client egress. Changing mobile IP can require updating the restriction and repeating admission. Do not remove the temporary source restriction simply because loopback authentication succeeded. No public activation is authorized by this checklist.
3. To separate mobile access performance from server overhead, collect matched no-tunnel and tunnel measurements on the same handset, access network and destination; repeat in different time windows. Record upload, download, idle and loaded RTT, loss, jitter and reconnect. Run real two-way audio and video tests; target at least 30 minutes audio and 15 minutes video, with no disruptive outage, and record observations rather than promise guaranteed performance. Test iOS and Android and the intended Iranian carrier. Shared home WAN and carrier availability remain dependencies.
4. Only after owner acceptance of the free pre-purchase trials consider a purchased domain. A free owner-controlled DNS option may be evaluated separately, but neither a free account nor a purchase is implicitly authorized. A durable endpoint requires authenticated, verified DNS reconciliation with WAN changes and a trusted certificate lifecycle with prevalidation and recovery. No permanent hostname or public CA certificate is configured yet.
5. For persistent admission independent of client source addresses, implement and validate separate per-device credentials, revoke one credential without accepting further sessions from it, independently enforce network containment, and verify real external positive and negative admission. Prove service starts only with its security policy and stops safely after failure. Prove WAN-change protection at the actual gateway/network boundary, not just a static list at the application.
6. Only after the persistent service requirements pass consider leaving the service accessible; management remains private. Do not advertise home-hosted connectivity as guaranteed or distribute unvalidated profiles. Full acceptance additionally requires actual intended-carrier tests on both supported platforms.

## Current evidence

The owner-only French 4G restricted connection and safe closure were observed. Local certificate replacement, source-independent authentication, and synthetic Android/iOS hostname profile checks succeeded. These results do not establish persistent public readiness, actual Iran access, voice/video performance or device leak protection. The owner explicitly deferred domain purchase until acceptable real-world VPN performance. Use the separate transition and pilot records for observed facts.
