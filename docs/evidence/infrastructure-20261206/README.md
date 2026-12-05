# Infrastructure evidence, 6 December 2026

These records contain sanitized metadata collected for the infrastructure documentation. All times use `Europe/Paris` / CET unless a field explicitly says UTC. They are point-in-time observations, not continuous monitoring or external-client acceptance.

| Record | Scope |
|---|---|
| [Pi observation](pi-observation-20261206.json) | Dedicated VPN host: resources, interfaces, policy routing, listeners, services, timers, selected firewall predicates and narrowly selected deployed-source comparisons |
| [Router observation](router-observation-20261206.json) | Project-scoped edge/downstream router versions, routes, link metadata and forwarding/isolation observations |
| [Workstation observation](workstation-observation-20261206.json) | Development workstation interfaces and default-route metadata |

The original operator-supplied inventory is `ByNet_Device_Inventory_FA_2026-12-06.txt`, document version 1.0, declaring an observation time of 2026-12-06 00:10 CET. Its SHA-256 is `1a144e48b0e496d1c603503cb1986554f921bf27ca1e31873c31faff40f5e389`. It is restricted operational evidence and is not included in this repository because it contains actual deployment addresses and identifiers.

Address and identity role labels are defined in the [English infrastructure document](../../bynet-infrastructure.md) and its [Persian companion](../../bynet-infrastructure-fa.md). The labels describe the same infrastructure without publishing operational endpoint values. No real client profile, credential, key, database content, router backup, private address, public IP, MAC address or serial is included in these records.

## Evidence interpretation

- `VERIFIED_LIVE`: returned by a bounded read-only command during this audit.
- `OWNER_SUPPLIED_INVENTORY`: stated in the attached inventory; not automatically reverified.
- `USER_REPORTED`: directly reported by the operator in this session.
- `CODE_EXPECTED`: behavior in reviewed source, not a live operational test.
- `HISTORICAL_CHECKPOINT`: a prior dated development/operations record.
- `INFERRED`: a conclusion from stated evidence and topology.
- `NOT_VERIFIED`: outside the completed checks or requiring unavailable clients/approvals/window.

The router collector's `VERIFIED_LIVE_CONFIG` means the specific installed predicates, indirect address-set memberships, ordering and hooks were observed. It does not claim a new packet-level enforcement test. Its initial uncertainty was resolved by a targeted follow-up through 00:30 CET; use the final observation rather than the earlier partial extraction.

An active listener does not prove external reachability. An enabled timer does not prove its command has succeeded; service exit status and last-trigger observations are recorded separately. A successful periodic oneshot normally appears inactive between runs. Process start timestamps and restart counters do not constitute an uptime SLA. File-hash matches cover only the named source files, not private configuration, complete release contents or the exact code already loaded in running processes.

Collection reused existing authenticated administrative access and existing host-key verification. No service restart, route/firewall change, firmware update, password entry, host-key enrollment, database read, profile read, packet load test or induced outage was performed. Documentation publication is a separate Git-only change.
