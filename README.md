# FamilyVPN

Private, owner-operated connectivity for family members using existing messaging applications. Development starts with safe infrastructure and proven clients; a custom mobile app is optional and only justified by measured need.

## Infrastructure

- UniFi Cloud Gateway Fiber: main gateway and existing baseline WireGuard service.
- GL.iNet Flint 2: separate downstream router with AmneziaWG support.
- Dedicated Raspberry Pi 5: ARM64 Linux host with Xray installed.
- U7-Pro: existing home wireless network; no VPN processing role.

The existing separate home-control Pi is out of scope. All server-side equipment stays in France. The three candidate transports share the same home internet connection; none has been validated on the intended external mobile network yet.

See ROADMAP.md, docs/architecture.md and docs/security.md. Private addresses, credentials, and device exports stay outside Git.

For the offline Phase 01 readiness validator, test instructions, and operational evidence checklist, see [docs/phase-01.md](docs/phase-01.md). Its results are operator-supplied assertions, not live connectivity tests.
