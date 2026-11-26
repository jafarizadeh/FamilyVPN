# Phase 01: readiness and acceptance evidence

This is an offline planning and evidence checklist, not a deployment instruction. The operator performs all device inspection and any later changes under separate authorization. The validator does not inspect devices, verify claims, test a network, or establish compatibility. Record only sanitized status labels in its JSON; keep backups, endpoints, identifiers, profiles, credentials and operational details in protected storage outside Git. Never put them in evidence, terminal output, test fixtures or logs.

## Use

Run from the repository root with Python 3:

```sh
python3 -m unittest discover -s tests -v
python3 scripts/validate_evidence.py examples/sanitized-evidence.json
```

The example deliberately reports NOT_TESTED and exits 1. Copy the example to an appropriate local, untracked location and replace labels only after inspecting evidence. Every field is mandatory; only exact `PASS`, `FAIL`, and `NOT_TESTED` strings are accepted. `PASS` means the stated exit criterion was observed, `FAIL` means a test failed, and `NOT_TESTED` means it has not been established, including inconclusive results. No free text or extra fields are accepted. Invalid JSON, duplicate or unknown fields, missing fields, and invalid values exit 2 without echoing input. Exit 0 means every field is PASS; exit 1 means at least one FAIL or NOT_TESTED. Overall FAIL takes precedence over NOT_TESTED. Output order is fixed. This is a strict all-three-transport acceptance summary; individual fields can guide an earlier rollout without claiming overall acceptance.

Local labels report operator observations on the local test environment. External labels require actual observations from outside the home; carrier call labels require the intended carrier and intended devices. A local PASS cannot establish an external PASS. Results are assertions, not independently verified evidence. Retain supporting records separately and safely; use no sensitive detail in this JSON.

## Backup, restore and isolation checklist

Before changes on each of the gateway, Flint and dedicated Pi:

- `backups_inspected`: PASS only when a current, protected, device-appropriate backup and a sanitized inventory of relevant settings are confirmed readable and complete by the operator. Include existing VPN configuration and dependencies without exporting secrets into this repository. Record a recovery path and an operator-controlled maintenance window.
- `restore_proven`: PASS only after the operator proves restoration from those backups in an isolated, non-production recovery environment, verifies the restored settings and management access, and documents how to revert the actual device. If a safe representative restore is unavailable, leave NOT_TESTED; do not restore a production device merely to satisfy this gate.
- `management_preserved` and `existing_services_preserved`: PASS only after management access and the pre-change home services have been checked before and after the authorized test, including after rollback. Any loss is FAIL; stop and use the prepared recovery plan.

For **each** transport, local fields mean:

- `authenticated_client`: an authorized individual client connects in the local test and an unauthorized client is rejected; existing profiles remain intact.
- `ipv4_isolation` and `ipv6_isolation`: using representative clients and destinations, access to home LANs, router and Pi administration, unrelated private services, and another VPN client is rejected on the respective address family, while intended egress still works. Verify IPv6 even if it is intended to be unavailable: prove it cannot bypass isolation. Unknown coverage is NOT_TESTED.
- `dns_egress`: the authorized client reaches the intended internet egress and DNS resolves through the intended path; check for unintended DNS or address-family leaks.
- `rollback_proven`: the operator safely returns the tested change to the inspected baseline, confirms management and existing services, and records the result. An unexecuted plan is NOT_TESTED.

For **each** transport, external fields require an actual external session: `owner_connection` is a successful owner-device connection outside the home; `carrier_connection` is a successful connection on the intended carrier. On that carrier, `two_way_audio` and `two_way_video` require a real call with both directions observed, `reconnection` requires recovery after an actual connection interruption, `dns_routing` requires the intended DNS path and no observed leak, and `home_lan_rejected` requires attempted home-LAN access to be rejected. Record PASS only for the transport and test actually exercised; do not infer outcomes from another transport or a local test. FAIL or inconclusive isolation blocks progression for that transport.

## Staged rollout and gates

1. **Baseline:** inspect all three devices and dependencies, obtain protected backups, prepare recovery, and prove a safe representative restore. Confirm the gateway's management and existing services, plus both Pi interfaces. The Pi's Ethernet default route and separate Wi-Fi management path must remain independently reachable as intended; verify the management path and default route before, during and after any authorized Pi test and rollback. Stop if either path or unrelated services are disrupted.
2. **Gateway WireGuard:** preserve the two existing server configurations and profiles. With separate authorization, locally validate an individual authenticated client, isolation in both address families, egress, DNS, and rollback. Stop on any failed or unproven isolation or lost management.
3. **Flint AmneziaWG:** independently apply the same local gates. Flint is downstream of the gateway: document both translation boundaries and the intended endpoint path, and verify return traffic and isolation across both devices. Do not assume double NAT or the observed installed tools prove reachability. Preserve both management paths and gateway services.
4. **Dedicated Pi alternative:** independently apply the local gates to a vetted authenticated configuration. Account for gateway-to-Flint-to-Pi traversal and return traffic through both NAT boundaries; preserve Ethernet's default route and Wi-Fi management. The previously observed local loopback test is not external acceptance. Stop if management, isolation, routing or rollback cannot be verified.
5. **External acceptance:** only after the corresponding local gates pass, test an owner's device from outside the home, then the intended carrier and actual two-way audio/video, reconnection, DNS and home-LAN rejection. Keep each transport's results separate. If participants or carrier access are unavailable, leave these fields NOT_TESTED. The three paths share one home WAN and cannot guarantee connectivity across all restrictions.

No router, firewall, routing, service activation, backup export, restore or deployment commands are provided here. Actual changes need operator authorization and device-specific reviewed procedures.

## Vendor backup references

- UniFi: https://help.ui.com/hc/en-us/articles/360008976393-Backups-and-Migration-in-UniFi (full system backup via Settings > Control Plane > Backups).
- GL.iNet: https://docs.gl-inet.com/router/en/4/tutorials/how_to_upgrade_downgrade_router/ (configuration backup through LuCI; keep the backup compatible with its original firmware).
