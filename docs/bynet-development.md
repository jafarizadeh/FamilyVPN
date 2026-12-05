# ByNet development — local web release and Pi host stage

Owner decision: 2026-12-03. Continue autonomously using Codex/Astra, preserve the current trial as much as possible, and deliver a web application first. The owner has no domain, Mac or Apple Developer account and explicitly requested the complete local version. Internet exit remains the owner's home in France, with approximately 20 devices as the eventual target.

## Delivered locally

The loopback-only administrator dashboard and user portal are running on the Ubuntu development workstation at `http://127.0.0.1:8787/` and `http://127.0.0.1:8787/app/`. Use `python3 scripts/bynet_local.py` for future foreground starts and `python3 scripts/bynet_local.py status` for readiness. The launcher initializes private state once and preserves its administrator key and registrations on restart. Read [local setup](bynet-local.md) for sign-in and scope.

The administrator can register individual Android/iOS identities, set volume and first-use/absolute time policies, disable, revoke, renew and rotate subscription tokens. The user portal supports token/URL/file/QR input, server-reported usage and expiry, download/handoff to sing-box, and an offline public shell without cached credentials. Persian and English are supported. Core 1.14.7 registration is accepted and defaulted in the administrator UI.

The backend includes scoped authentication, private SQLite state, transactional counters, immutable first-use activation, atomic wall/monotonic/boot-clock persistence, terminal revocation, per-device workers and independent deadline guards. Unmeasured traffic tails are explicitly marked. Uncertain old finite quota is held separately from measured traffic; increasing the cap grants only its additional allowance and retains history. This does not claim exact byte billing.

## Local release evidence

- The final full suite ran 397 tests: 390 passed, with 7 opt-in real-engine cases skipped in that invocation. Those 7 cases were then run separately and all passed against verified Xray 26.11.9.
- Six targeted real-engine checks passed in 33.549 seconds. They exercised existing TCP/UDP stream isolation, cached-credential denial, independent cutoff, expiry renewal, finite-quota recovery, occupied ports and private control-plane exclusion.
- The final 20-worker/20-client loopback run passed eight simultaneous TCP+UDP rounds per identity, with at least 4,096 new measured bytes for each device and no guard replacements. All were admitted in 20.005 seconds; the maximum observed full controller work cycle was 0.047 seconds. This is a functional desktop test, not a WAN-throughput or phone-capacity guarantee.
- The advertised standalone lab also passed all six stages, including immediate restart after TIME_WAIT, unchanged first-use expiry and live quota cutoff.
- Actual HTTP and headless browser checks covered both interfaces, authentication, uncertainty/held allowance, QR decoding, safe profile handoff, and offline credential cleanup. Android/iOS TLS profile output passed local schema checks with actual sing-box Cores 1.12.0 and 1.14.7.
- The original checkout's 77 baseline source files still match their preserved hashes. No private/build artifact is an unignored new source file. The development diff passed whitespace checks.

Reproduction commands, final source digests and limits are in [release checks](bynet-release-checklist.md) and [backend operation](bynet-backend.md).

## Raspberry Pi host stage

The operator installed the immutable release on an ARM64 Pi running Debian 13 and Python 3.13.5. All 37 targeted host-bundle and ingress tests passed on Ubuntu and on the Pi. The separate API, runtime, firewall and ingress relay were running before the controlled reboot. The operator reached the Pi dashboard over an SSH loopback tunnel on local port 8788 using the migrated administrator key. Administration stayed private and required no domain.

An authenticated VLESS session using verified TLS reached a public HTTPS endpoint with HTTP 200 and the expected French home exit. Raw UDP/DNS also returned a response. Tests exercised destination blocking and local-account isolation, first-use expiry and a live finite-quota cutoff. Both temporary profiles were revoked. The individual measurements and their scope are recorded in [release checks](bynet-release-checklist.md).

The full Pi reboot restored the legacy trial, its guard, Xray and SSH automatically. The trial’s recorded deadline remains 2026-12-09 20:57 Europe/Paris. After backing up the boot command line and adding `cgroup_enable=memory`, the operator verified a 768 MiB limit on the ByNet service group.

A runtime startup retry on that reboot left the new ingress inactive. The operator updated the systemd 257 runtime unit and its renderer to keep ingress running. After the change, terminating only the new runtime main process triggered automatic recovery of both runtime and ingress. The legacy trial and SSH continued uninterrupted during that test. A second full reboot with the fix and automatic phone reconnection remain unverified.

On the Pi, all 20 profiles passed a light HTTP-over-authenticated-TLS/TCP and UDP/DNS workload using a disposable database. Each recorded usage and recent activity with available enforcement, and kept its worker epoch. Admission took 23.43 seconds and the run took 26.83 seconds. Peak service-group memory was about 376.5 MiB under the 768 MiB limit. Test clients used direct loopback connections while the production runtime and relay were paused. The legacy trial stayed up, all test workers stopped afterward, and the production runtime resumed automatically. The production database remained unchanged.

## Remaining acceptance

The desktop launcher serves the web interfaces on loopback. The Pi hosts the separately configured transport. The browser manages subscriptions and sing-box supplies the system VPN. Router forwarding for the new phone profiles remains unopened and external WAN ingress remains unverified. Field acceptance still requires physical Android and iOS handsets with Core 1.14.7, leak checks, calls during network switching and sustained relay/WAN throughput measurements with 20 physical devices.

Native development was deferred after an Android feasibility build. The earlier debug APK predates later source fixes. An iOS native build and signing remain pending.
