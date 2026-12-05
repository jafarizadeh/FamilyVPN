# Operations checkpoint — 2026-12-04 12:46 CET

## Observed

- Dedicated Pi reachable; eight protected service invocation IDs unchanged throughout observer repair and backup validation. No failed units at final check.
- Activity-history contention fix deployed with code-only rollback backup; manual and scheduled sample succeeded. 58 related offline tests passed. Historical missing samples remain unknown.
- Latest daily SQLite backup invoked successfully; both generations passed hashes/integrity; separate scratch restore passed. Live SQLite quick_check: ok, nonrevoked ByNet devices: 0, open epochs: 0.
- Legacy pilot still active; no established TCP sessions; inbound accept counter unchanged at 220971 packets / 72045315 bytes during this check. These are aggregate firewall counters, not authenticated usage.
- WAN guard latest observations ready. HTTPS from owner LAN: portal 200, unauthenticated status and profile 401, admin and health 404; TLS verification succeeded.

## Outstanding gates

- Observe sustained activity-history and backup timer operation. Maintenance preflight tests passed but Python 3.14 emitted unclosed-connection ResourceWarnings; review separately before using that tool operationally.
- Whole-host reboot/power-loss and actual WAN address change, external independent HTTPS and real phone VPN acceptance remain untested. Do not disrupt the existing legacy profile to perform these tests.
- Owner alert destination and encrypted off-device backup key/destination remain to be selected. No credential-bearing backup exported.
- No new profiles, router or firewall changes, API/runtime restarts, or source database restores were performed.
- Repository has substantial existing uncommitted changes. This checkpoint does not commit or push them.
