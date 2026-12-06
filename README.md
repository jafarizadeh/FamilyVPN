# FamilyVPN / ByNet

Private, owner-operated connectivity through the French Internet connection for authorized users outside France. Development uses existing VPN engines; the current mobile delivery path uses maintained sing-box clients.

## Infrastructure hardening handoff — 6 December 2026

The [hardening handoff](docs/bynet-infrastructure-hardening-20261206.md), [Persian report](docs/bynet-infrastructure-hardening-20261206-fa.md), and [operation evidence](docs/evidence/hardening-20261206/README.md) record the active backup-monitor improvement, successful local scratch restore, first verified encrypted copy on Ubuntu, DHCP reservations and preservation of running service identities. The admission fix is tested and staged in an **inactive** release; activating the running controller remains a separate maintenance step. The owner accepted the current ISP exit address and deferred decryption of the off-device copy. This checkpoint also brings the existing development source into Git without deploying its dashboard assets.

## Current infrastructure reference — 6 December 2026

The [complete infrastructure and connectivity reference](docs/bynet-infrastructure.md), its [Persian companion](docs/bynet-infrastructure-fa.md), and the [sanitized observation records](docs/evidence/infrastructure-20261206/README.md) describe the actual device roles, two-router forwarding path, Pi data/management routing, service ports, release provenance, resource limits, maintenance jobs and remaining acceptance checks.

Read-only observations found the managed ByNet services and the separate existing trials running. The owner reports successful direct-IP profiles on Android and iOS with sing-box Core 1.14.7; the phones were unavailable for this audit. The supplied inventory identifies the French WAN address as dynamic, so a guaranteed static French exit is not established. These dated findings supersede older infrastructure-status statements where explicitly identified; they do not prove continuous availability or publish the separate uncommitted development worktree.

## Infrastructure

- UniFi Cloud Gateway Fiber: main gateway and existing baseline WireGuard service.
- GL.iNet Flint 2: separate downstream router with AmneziaWG support.
- Dedicated Raspberry Pi 5: ARM64 Linux host with Xray installed.
- U7-Pro: existing home wireless network; no VPN processing role.

The existing separate home-control Pi is out of scope. All server-side equipment stays in France. Candidate transports share the same home Internet connection; they do not provide independent WAN redundancy. Use the current infrastructure reference above for observed deployment and client-test status.

See ROADMAP.md, docs/architecture.md and docs/security.md. Private addresses, credentials, and device exports stay outside Git.

## Historical phase records

For the offline Phase 01 readiness validator, test instructions, and operational evidence checklist, see [docs/phase-01.md](docs/phase-01.md). Its results are operator-supplied assertions, not live connectivity tests.

The [Phase 04 private stage](docs/phase-04-private-stage.md) records earlier operator observations and the 2026-11-27 offline review. Its public-deployment blockers belong to that historical checkpoint. Later observed infrastructure and remaining current gaps are documented in the dated reference above. The stage scripts perform live operations and have no dry-run mode; development checks use only the [offline unit tests](tests/README.md).
