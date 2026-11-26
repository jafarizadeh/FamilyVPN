# Phase 01: readiness and acceptance evidence

This is an offline planning and evidence checklist, not a deployment instruction. The operator performs all device inspection and any later changes under separate authorization. The validator does not inspect devices, verify claims, test a network, or establish compatibility. Record only sanitized status labels in its JSON; keep backups, endpoints, identifiers, profiles, credentials and operational details in protected storage outside Git. Never put them in evidence, terminal output, test fixtures or logs.

## Use

Run from the repository root with Python 3:

```sh
python3 -m unittest discover -s tests -v
python3 scripts/validate_evidence.py examples/sanitized-evidence.json
python3 scripts/validate_evidence.py examples/sanitized-evidence.json --candidate gateway_wireguard
```

The example deliberately contains only NOT_TESTED and exits 1 in both modes. Copy it to an appropriate local, untracked location and replace labels only after inspecting evidence. Every field is mandatory, including unselected transports and both `external.ios` and `external.android` blocks. Only exact `PASS`, `FAIL`, and `NOT_TESTED` strings are accepted. `PASS` means the stated criterion was observed, `FAIL` means a test failed, and `NOT_TESTED` includes unavailable or inconclusive results. No free text, identifiers or extra fields are accepted.

Input must be a single UTF-8 JSON document without a byte-order mark, at most 65,536 bytes including whitespace. Malformed JSON, duplicate/unknown/missing fields, nonstandard constants, wrong types, unsupported versions, excessive input and file errors exit 2. The entire document is validated before any stdout output, even in candidate mode. Errors never echo input, filenames or exception details; valid output uses fixed labels and allowed statuses in a fixed order.

| Summary | Required observations |
|---|---|
| `local_readiness.TRANSPORT` | All shared `common` and that transport's `local` fields PASS; prerequisite for an authorized external trial only. |
| `candidate_readiness.TRANSPORT` | Local readiness plus every external field on **both iOS and Android** PASS for that transport. |
| `final_all_three` | All three candidates PASS. |

Each summary uses FAIL before NOT_TESTED before PASS. Shared common gates cover all three devices and block every candidate when failed or unproven. Other transports' local/phone outcomes do not affect a selected candidate, but always affect final acceptance. A local PASS does not override a failed external check; stop that candidate's progression on any external FAIL.

The default exit code follows `final_all_three`. `--candidate` selects exactly one of `gateway_wireguard`, `flint_amneziawg`, or `pi_alternative`; its exit code follows that candidate's full readiness. Output always includes all summaries and explicit `gate` and `result` lines. A candidate exit 0 may coexist with final FAIL or NOT_TESTED; it makes no all-three claim and grants no deployment authorization.

| Exit | Meaning for the selected gate |
|---|---|
| 0 | PASS: every required observation is PASS. |
| 1 | NOT_TESTED: some required evidence is unproven, with no required FAIL. |
| 2 | Invalid input or invocation; no readiness result is emitted. |
| 3 | FAIL: at least one required observation failed, even if others are NOT_TESTED. |

## Intentional v1 to v2 transition

This validator accepts **schema version 2 only**. V1 combined external observations cannot establish separate phone results, so even an all-PASS v1 document exits 2. Start from the v2 example; retain common/local labels only where the underlying observations still apply, and leave both new phone blocks NOT_TESTED until each is independently supported. Never duplicate a v1 external label across platforms. Merely changing `schema_version` is invalid. There is no automatic migration or inference.

Update callers: v1's exit 1 combined FAIL and NOT_TESTED; v2 uses 3 for FAIL and 1 for NOT_TESTED. The former `overall` line is replaced by explicit summaries, `gate` and `result`; common rows now start with `common.`, and external rows include the platform. Tests cover v1 rejection, incomplete migration and these exit semantics.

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

For **each transport and each phone platform**, external fields require an actual external session: `owner_connection` is a successful owner-controlled device connection outside the home on that platform; `carrier_connection` is a successful connection on the intended carrier. On that carrier, `two_way_audio` and `two_way_video` require a real call with both directions observed, `reconnection` requires recovery after an actual connection interruption, `dns_routing` requires the intended DNS path and no observed leak, and `home_lan_rejected` requires attempted home-LAN access to be rejected. Record PASS only for the transport, platform and test actually exercised; do not infer outcomes from another platform, transport or local test. FAIL or inconclusive isolation blocks progression for that transport.

## Operator decision checklist

- [ ] **Before any change:** obtain separate operator authorization, inspect the baseline/dependencies and a fresh protected backup for each device. Confirm readability, completeness, device/firmware compatibility and a safe representative restore with restored settings and management checked. A backup file's existence alone is insufficient; unavailable restore proof stays NOT_TESTED.
- [ ] **Prepare each stage:** choose one transport at a time (gateway, then Flint, then dedicated Pi), a maintenance window, explicit stop conditions and a device-specific rollback to the inspected baseline. Preserve both existing gateway VPN configurations/profiles and home services. Verify the Pi's Ethernet default route and separate Wi-Fi management path before, during and after its test and rollback.
- [ ] **Local decision:** with the reviewed procedure, verify authentication/rejection, IPv4/IPv6 isolation, egress and DNS. For downstream candidates, account for both NAT boundaries and return traffic. Installed tools and the historical Pi loopback smoke test establish no external PASS. Advance to external trials only with the relevant local/shared gates proven.
- [ ] **Stop and roll back:** on lost management, service disruption, failed/inconclusive isolation, unexpected routing or inability to verify rollback, stop progression and use the prepared recovery procedure. After each staged rollback, verify baseline settings, management paths and existing services. Record rollback PASS only after execution; if recovery fails, halt and use the operator's recovery path before another stage.
- [ ] **External phones:** after local gates, test an owner-controlled device outside the home, then the intended carrier, separately on iOS and Android for each candidate. Observe real two-way audio/video, interrupted-session reconnection, DNS routing and attempted home-LAN rejection. Missing participants, unavailable carrier or inconclusive tests stay NOT_TESTED; any failed check stops that candidate's progression.
- [ ] **Decide scope:** a candidate PASS applies only to its tested path and phone platforms. Final acceptance needs all three candidates. Reassess affected labels after configuration/client/network changes; keep protected supporting records outside Git. The paths share one home WAN and cannot guarantee connectivity across all restrictions.

No router, firewall, routing, service activation, backup export, restore or deployment commands are provided here. Actual changes need operator authorization and device-specific reviewed procedures.

## Vendor backup references

- UniFi: https://help.ui.com/hc/en-us/articles/360008976393-Backups-and-Migration-in-UniFi (full system backup via Settings > Control Plane > Backups).
- GL.iNet: https://docs.gl-inet.com/router/en/4/tutorials/how_to_upgrade_downgrade_router/ (configuration backup through LuCI; keep the backup compatible with its original firmware).
