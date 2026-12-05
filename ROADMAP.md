# Roadmap

Status labels: VERIFIED, READY, IN PROGRESS, BLOCKED, NOT STARTED, PLANNED. A stage is verified only with evidence; local tests are not external connectivity tests.

| Phase | Deliverable | Status |
|---|---|---|
| 00 | Hardware, reserved addresses, SSH, updates and software installation | VERIFIED (pre-project checks) |
| 01 | Safe operational baseline, backups, threat model, rollback and diagnostic tests | IN PROGRESS |
| 02 | Existing WireGuard baseline; verify isolation and local/external connection | NOT STARTED |
| 03 | Flint AmneziaWG; local validation, isolation, independent client profiles | BLOCKED (isolated kernel test failed; investigate before live use) |
| 04 | Dedicated Pi alternative transport; local validation, isolation and authenticated profiles | IN PROGRESS (private TLS stage deployed with dedicated UID; LAN iOS and restricted French 4G pilot verified; pilot closed; independent family trial, certificate rotation and admission hardening validated locally; real trial pending) |
| 05 | Tests on iOS and Android with intended carrier, including real voice/video calls | IN PROGRESS (iOS LAN and restricted French 4G verified; independent Android/iOS candidate integration lab passed; actual Android, calls, leakage and Iran pending) |
| 06 | Stability, recovery, latency and operational tuning | IN PROGRESS (local certificate rotation and source independence validated; real renewal, WAN change and performance pending) |
| 07 | Private ByNet administration, device enrollment and user policy management | NOT STARTED (after transport acceptance) |
| 08 | Dedicated ByNet Android/iOS applications using maintained VPN engines | PLANNED (product goal; implementation gated by transport acceptance, platform feasibility and distribution review) |
| 09 | Final security review, recovery and maintenance runbook | NOT STARTED |

## Gates

1. Inspect and back up the three devices; do not expose management or change the primary network.
2. Validate local configurations and isolation; preserve the management path and prove rollback.
3. Test external access first on an owner's device, then on the intended carrier. Do not claim success without real tests.
4. Use existing maintained clients for transport validation first. The intended final product is the dedicated ByNet application, reusing reviewed, maintained VPN engines and preserving a standard-client fallback. Do not implement new cryptography.
5. Final acceptance requires actual two-way audio, video, reconnection, DNS routing, and explicit home-LAN access rejection tests.

## Product direction — owner decision, 2026-11-27

- ByNet is the intended final user-facing application for Android and iOS. Existing clients such as sing-box are the test and comparison instruments until real-world transport behavior is accepted, and remain a useful fallback afterward.
- Do not prioritize custom mobile UI, domain purchase, or web design over actual connection and two-way call validation on the intended Iranian carrier.
- After transport acceptance, implement the private administration and user-policy layer, then a small dedicated client MVP (secure enrollment, connection/disconnection, status, reconnect, remaining validity/traffic when applicable). Evaluate device-bound enrollment and platform distribution, engine licensing and security before release.
- Prefer high usable bandwidth for family users; verify real tunnel capacity before selecting limits, and preserve home-network isolation and fair access.
- Keep the existing repository name and working deployments unchanged until a separate reviewed migration is needed. No domain registration is authorized by this decision.

## Current owner direction — 2026-12-03

The current implementation workstream is documented in [bynet-development.md](docs/bynet-development.md). Development may proceed autonomously in an isolated worktree while the current trial remains available. The next deliverable is a functional private web administration and user subscription portal, backed by persistent server-side policy enforcement. Mobile traffic continues through maintained sing-box clients for this release. Native Android feasibility work is retained; iOS signing/build requires unavailable macOS/developer infrastructure and is deferred. Domain purchase is not a prerequisite for local development. No public deployment or successful external acceptance is implied by these decisions.

## Infrastructure progress — 2026-12-04

| Workstream | Latest evidence | Remaining gate |
|---|---|---|
| Domain / HTTPS | Public portal and local TLS/authorization probes passed; owner reported portal access before and after reboot | Independent continuous external probe and authenticated mobile tunnel |
| Startup / recovery | Reboot and automatic service recovery passed after correcting the stored firewall command | Cold boot with new WAN observer ordering; actual power loss |
| WAN guard | Installed, periodic refresh verified; synthetic address-change and DNS-lag tests passed | Actual WAN change and independent reachability |
| Accounting | Admission fencing and conservative recovery deployed; real synthetic process-kill tests passed on target | Unrecorded in-memory traffic cannot be exactly reconstructed; real power-loss validation |
| Monitoring | Activity history deployed; contention fix and external probe candidate verified | Independent monitoring host and notification channel |
| Backups | Local SQLite backup/restore passed; off-Pi destination and owner key ready; encrypted transfer/retention candidates tested | Operational encrypted export, owner restore acceptance and daily scheduling |
| Mobile / performance | Maintained-client workflow and Android feasibility retained | Independent Android/iOS/carrier and 20-device capacity tests |

Refer to the latest dated checkpoint records rather than treating historical
phase descriptions as the current deployed state. Keep the legacy trial,
operational profiles, real private addresses, keys and database copies outside
Git. Do not claim production acceptance without the outstanding tests.
