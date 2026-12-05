# Maintenance and disaster-recovery readiness — 2026-12-04 12:55 CET

## Completed

- ResourceWarning allocation traces established that five unclosed SQLite connections belonged to synthetic tests (not the deployed runtime or the preflight reader, which closes in finally). Test-only changes retain transaction handling and explicitly close connections. 69 relevant tests passed on Ubuntu with zero ResourceWarning.
- Read-only live preflight executed twice under the bynet account: all nine aggregate counts zero, error null, maintenance_authorized false, admission race explicitly acknowledged.
- Actual systemd dependencies inspected: firewall, WAN initialization and admission firewall precede runtime; ingress follows runtime; public API/firewall precede public gateway. Core units and all five ByNet timers enabled. Pi NTP synchronized. No real reboot or WAN change performed.
- Standalone public HTTPS boundary probe, six synthetic tests, candidate external systemd unit/timer and operator documentation added. Static unit verify exit zero; unrelated AnyDesk PIDFile warning on desktop left untouched. Live owner-LAN probe passed all five HTTP statuses and TLS twice. External host/path remains unverified; no independent timer installed.
- Offline encrypted-generation export candidate and five real GPG synthetic tests added. Correct-recipient decryption, original manifest/integrity and separate SQLite restore passed; wrong recipient, changed ciphertext, duplicate export, concurrent backup lock and interrupted export rejected or safely handled. No actual user database or private key exported; no recovery key created for production. Candidate uses public-only sender keyring, exact independently verified recipient and ciphertext-only publication; no sender signature/freshness proof or full-host restore.
- Copied only reviewed source and synthetic tests to a temporary directory on the Pi; 11 external-probe and GPG tests passed on Python 3.13.5 / GnuPG 2.4.7. Scratch directory cleaned. No production installation.

## Final observations

- Zero failed units, eight protected process invocation IDs unchanged, WAN guard ready; backup service last result success. Activity observer 12 successful samples since 12:45 (including manual sample), no new unavailable result during short observation.
- Legacy pilot active, zero established TCP sessions, unchanged accept counter 220971 packets / 72045315 bytes; aggregate firewall counters do not prove authenticated usage. No new profiles, no open epochs.
- No production service restart, router/firewall change, production credential export, key selection or account enrollment. Existing worktree changes preserved, no commit/push. No additional Codex process was needed.

## Remaining gates

Independent external host and owner alert destination; explicit off-device storage and recovery key custody; actual encrypted backup transfer/restore and retention; full host restart/power-loss and WAN-change tests when legacy can safely be interrupted; physical mobile and capacity acceptance; exact accounting tail remains conservative under power loss.
