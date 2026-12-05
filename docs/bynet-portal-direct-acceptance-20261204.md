# Portal direct-routing exception — 2026-12-04

Owner reported that the portal opened over mobile data when Sing-Box was
disabled, while it failed when the VPN was enabled. Existing home-address
hairpin protection was retained. The API profile renderer now selects the
exact-host, exact-public-IPv4, TLS TCP/443 exception documented in
bynet-domain-profiles.md for matching registered system-trust domain profiles.
No existing subscription token, transport identity, quota, validity, server
runtime configuration, firewall or router policy was modified.

Validation:
- 20 focused synthetic domain-profile tests; 805 full-suite tests, 796 passed,
  9 skipped, zero failures or ResourceWarning.
- Pinned Sing-Box 1.14.7 accepted generated Android, iOS and lab profiles.
- Isolated loopback-only network namespace, real pinned Sing-Box mixed
  inbound, synthetic VLESS/TLS server and trusted synthetic certificates:
  exact portal direct; ordinary HTTPS tunneled; portal SNI on a different IP
  tunneled; wrong SNI, subdomain, non-443 home port and private destination
  rejected; portal direct still works with synthetic VPN offline and other
  site has no direct fallback. DNS route structure and core configuration
  validated; this is not a physical phone or independent DNS wire test.
- Current operational canonical origin and configured numeric IPv4 matched
  DNS at preflight. Forty focused synthetic tests passed on Pi (20 per
  release); both role dry-runs passed. Exact previous code manifests
  verified; only backend/bynet/profile.py and scripts/bynet_domain_profile.py
  differ from the respective previous role release.

Activated 16:42 CET:
- Private API: 20261204-admin3-portalroute1.
- Public API: 20261204-platform2-portalroute1.
- Both delivery services and their gateway accepted. Existing admin UI and
  portal assets retained, anonymous private/public boundaries and normal TLS
  health passed. Protected runtime/ingress/legacy/firewall invocation records
  unchanged. One nonrevoked account and one open epoch preserved; aggregate
  recorded usage monotonic, reserved allowance and fault counts unchanged.
- Fresh root-private backup and scratch restore passed.
- Receipt: /var/backups/bynet-portalroute1-activation-20261204-5YtT70yf/.
  Rollback requires inspecting/removing only the two new
  97-portalroute1-release.conf overrides, reloading systemd, restarting the
  API services and starting the public gateway. Do not restore an older live
  usage database or stop runtime/ingress.

Existing phone profiles must be refreshed with the VPN disabled, using the
same subscription URL or a newly downloaded JSON for the same account.
The owner must verify the portal while VPN is active and ordinary traffic
still works. No real profile contents or credentials were read during
deployment. The HTTPS probe was from the management LAN; separate mobile
acceptance remains pending. The exception pins the current configured public
IPv4; a future changed WAN address or inaccessible TLS hostname requires
revalidation. No commit/push performed.
