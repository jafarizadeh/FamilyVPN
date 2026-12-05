# Controlled reboot acceptance — 2026-12-04

Owner authorized a needed reboot. Owner reported successful portal access in Chrome and Safari before reboot; cellular/independent path not explicitly confirmed. Preboot local HTTPS boundary probe passed. The 13:04 CET backup service completed; latest generation hashes and SQLite checks and separate scratch restore passed. Zero nonrevoked ByNet devices/open epochs and zero established legacy TCP sessions at both reboot gates. No router reboot or configuration changes, no profile issuance, no quota changes.

## First boot and repair

- Reboot requested 13:04:17; new boot and SSH confirmed 13:04:57. Legacy pilot and guard automatically active; ByNet firewall failed and dependents remained stopped (fail closed).
- Actual nft syntax check revealed an unprefixed persistent public-backend reply rule. Compared the exact expression to the reviewed original compatibility artifact; rule position was already before the reserved-address reject. Added only the missing `add rule inet bynet_stage bynet_output ` prefix. Root-private original backup: `/var/backups/bynet-reboot-firewall-20261204-gf6gi4h1/bynet.nft`. Old digest `4057e374b6a9467a32d684e5904539be89f363f5d9df94c9d85f0958656cace0`; repaired digest `04be030fba8fa07bf8f2425d6ad0c22a8f3a8200880cc743c1a97af31e12eb1d`. Atomic replacement only after real nft check passed. Existing narrow predicate and ordering unchanged. No general allow rule, no unrelated table change. The original file is defective and must not be blindly restored.
- Started affected ByNet firewall/dependencies/services; all active at 13:06:31. Legacy service was not restarted during this repair. WAN guard ready and local HTTPS boundary passed.

## Second boot: automatic recovery

- Reboot requested 13:07:05 with unchanged zero legacy accepted packets after first boot and no established/half-open sessions. New boot/SSH observed 13:08:07. All core services and six firewall tables automatically restored; local HTTPS passed. No manual service starts after second reboot.
- First scheduled WAN refresh returned unavailable; initializer remained fail-closed. Next automatic refresh succeeded (ready, bounded lease) by 13:09:07. Exact initial failure cause not established; investigate separately, do not weaken freshness or fail-closed behavior.
- At 13:09:30 systemd running, zero failed units, legacy listener active, 20 ByNet ingress listeners, Activity History successfully recorded, all five local HTTPS route/status checks and TLS passed. Preflight aggregate counts all zero after reboot.
- Legacy cumulative preboot counter 220971 packets / 72045315 bytes. nft counters reset on reboot, and accepted counter was zero after second boot. Prior usage must not be inferred from reset counters.

## Remaining acceptance

Owner repeats HTTPS from confirmed cellular-only connection after reboot. Real legacy tunnel authentication, new profile tunnel/mobile acceptance, true WAN address change, power loss with live accounting, off-device backup and external monitoring remain unverified. No more reboot needed for this specific repaired startup acceptance. A graceful reboot does not prove abrupt power-loss recovery. Review first-refresh WAN startup warning in a separate non-disruptive investigation.
