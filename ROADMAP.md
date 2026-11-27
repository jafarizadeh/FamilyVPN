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
