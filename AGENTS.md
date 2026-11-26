# FamilyVPN agent instructions

Purpose: private family connectivity between mobile devices and the owner's home in France. Use existing well-maintained VPN implementations. Never promise connectivity through every network restriction.

Scope:
- Work only in this repository. No changes to other projects, user configuration, accounts, SSH keys, devices, or live infrastructure without explicit operator authorization.
- The operator runs hardware inspections and deployments. Development agents must use local files, synthetic inputs, mock tests, and offline validation only.
- Never read, print, copy, commit, or transmit credentials, private keys, access tokens, real client profiles, personal identifiers, public IPs, or unredacted router backups. Keep sensitive operational values out of tracked files.
- Never expose administrative interfaces or enable unauthenticated services. Do not modify network/firewall/routing rules, firmware, or production VPNs from development tasks.
- Preserve existing home services and the dedicated server's management access. Device-specific changes require an inspected backup, rollback plan, and post-change verification.
- Prefer minimal dependencies, Python standard library, deterministic tests, explicit dry-run behavior, and safe defaults.
- Distinguish local tests from real external-network tests and observed facts from proposals. Mark unsupported or untested behavior honestly.
- Do not commit/push unless the operator instructs it for the current task. Do not run other Codex instances.

Acceptance: tests, documentation, diff review and a clear statement of remaining real-world validation.
