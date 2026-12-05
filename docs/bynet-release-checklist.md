# ByNet release checks

This record covers the ByNet control plane in the development worktree. A passing row requires a specific test and observation. Record tool versions, elapsed times, byte totals and anonymous device labels. Keep credentials, subscription URLs, real IPs, browsing destinations and profile bodies out of the evidence.

## Recorded checks

| Check | Result | Scope |
| --- | --- | --- |
| Canonical external profile renderer | 8 tests passed on the Ubuntu development desktop, 2026-12-03 | `python3 -m unittest discover -s tests -p test_external_client_profile.py` |
| Profile generator and core-version handling | 33 tests passed on the same desktop | `python3 -m unittest discover -s tests -p test_generate_client_profile.py`. Installed sing-box Core reported 1.12.0. |
| Mobile configuration parsing | 4 offline checks passed | Canonical ordinary TLS output with destination logging disabled. The Android and iOS variants each passed `sing-box check` with Cores 1.12.0 and 1.14.7. No tunnel was started. |
| Existing sessions and stalled controller | Passed with Xray 26.11.9 | Two authenticated identities exchanged TCP and UDP traffic. Revocation cut A's original sessions and blocked a fresh connection with its cached credential. B continued on its original sockets until its independent watchdog stopped it after polling ceased. |
| Occupied first listener | Passed with Xray 26.11.9 | A stayed unavailable, B became available, and the unrelated listener retained its port. |
| Expiry, renewal and finite quota | Passed with the integrated worker | Time renewal on an unlimited-byte device preserved its measured usage and surfaced the uncertain final interval. A finite device stayed closed until an explicit increase granted new credit. A separate exact test with a 1,000-byte cap, 15 measured bytes and an uncertain tail verified that raising the cap to 1,001 granted one byte. Spending it left zero available and 16 measured. |
| Unexpected guard death | Passed with Xray 26.11.9 | The controller observed the guard's death after the deadline and distinguished it from a scheduled expiry. |
| Clock recovery | 9 clock regressions passed | Injected clocks and boot identities covered clean reboot, a second boot whose uptime is numerically higher, same-boot rollback and downtime, old clock metadata, a slow wall-time read, and concurrent Store connections. Original deadlines and recorded usage were retained. |
| Private control API | Passed with Xray 26.11.9 | Direct HTTP health check returned 200. Authenticated UDP echo succeeded over the VPN. A health request through that VPN produced no new accepted connection at the disposable control API. |
| Twenty worker/client pairs | Passed on the Ubuntu desktop | All 20 identities recorded recent authenticated traffic. Eight simultaneous TCP and UDP echo rounds per pair added at least 4,096 bytes per identity. No guard was replaced. |
| Prior revocation experiment | Limited evidence | `scripts/stage_revocation_lab.py` closes the clients before restarting the shared service. Its observations cover fresh connections after revocation. |
| Device and carrier trials | Pending operator validation | Record each tested OS, app/core version, access network and result separately. |

The six targeted worker cases, including the instrumented private control API check, completed in 33.549 seconds on the final source. All used the integrated configuration factory and Xray 26.11.9. Only explicitly named local test echo ports were permitted in the fixture.

The separate 20-pair run admitted all workers in 20.005 seconds. Once all were active, the longest observed controller work cycle was 0.047 seconds and the longest interval between cycle starts was 1.000 seconds. The complete run took 30.60 seconds with 4.28 seconds user CPU and 2.09 seconds system CPU across the test processes. Go processes used `GOMAXPROCS=2`. These figures describe low-volume desktop loopback traffic. Target hardware, physical phones and carrier paths have separate acceptance checks below.

Source SHA-256 prefixes matched before and after the final runs. They were `6b064f2e1e59` for `state.py`, `fb91c884457b` for `runtime.py`, `30d604d24830` for `guard.py` and `1b7bb3958617` for `profile.py`.

Linux records wall time, monotonic time and the boot identifier together in a SQLite transaction. Elapsed monotonic time applies only within the recorded boot. A forward wall reading on another boot is evaluated against the stored deadlines. Ambiguous elapsed time holds existing time-dependent policies while preserving measured byte totals. A process-local identifier limits comparisons when the system has no readable boot identifier.

## Raspberry Pi host-stage evidence

The operator installed the immutable ARM64 release on Debian 13 with Python 3.13.5. Before the controlled reboot, the separate API, worker controller, firewall rules and ingress relay were running. The original trial retained its files and processes.

| Check | Observation |
| --- | --- |
| Host bundle and ingress source | All 37 targeted tests passed on both the Ubuntu development host and the Pi. |
| Verified TLS and France exit | An authenticated VLESS connection with verified TLS reached a public HTTPS test endpoint, received HTTP 200 and reported the expected French home exit. A separate raw UDP/DNS exchange returned a response. |
| Traffic and control isolation | The tested private, control and current home WAN destinations were blocked. An unrelated local account was denied access to the statistics endpoint. The controller account retained access. Inside the systemd service namespace, a cross-account connection test exercised the relay’s post-connect check of the kernel connection tuple and expected socket owner. |
| First-use cutoff and quota | A 60-second identity expired while a second identity stayed active. With a 7,152-byte quota, the worker stopped after 7,499 measured bytes. The observed overrun was 347 bytes in this run. Sampling does not establish a general overrun bound or exact byte billing. Both temporary profiles were revoked. |
| Private administration | Before reboot, the operator reached the Pi dashboard through an SSH loopback tunnel on local port 8788 using the migrated administrator key. The dashboard had no public listener. A domain was unnecessary. |
| Full Pi reboot and memory limit | The legacy trial, its guard, Xray and SSH all resumed automatically. After backing up the boot command line and adding `cgroup_enable=memory`, the operator verified `bynet.slice/memory.max` was 805,306,368 bytes (768 MiB). |
| New ingress recovery | On the first reboot, a runtime startup retry left ingress inactive under its `BindsTo` dependency. The renderer and live unit drop-in now use `Upholds=bynet-ingress.service` on the runtime unit under systemd 257. All 19 host-renderer tests passed after the change. The operator then sent SIGKILL to the new runtime main process only. The runtime restarted and ingress returned automatically. The legacy trial and SSH kept their original processes throughout this fault test. |
| Service diagnostics | Runtime and ingress report controlled errors without credentials to the journal. API logging remains disabled. |
| 20-profile light-load test on the Pi | All 20 identities passed HTTP over authenticated TLS/TCP and DNS over UDP. All 20 recorded usage, recent activity and available enforcement, and kept the same worker epochs. Admission took 23.43 seconds and the full exercise took 26.83 seconds. |
| Pi resource use during the light-load test | The service group peaked at 394,821,632 bytes (about 376.5 MiB) under the 768 MiB limit. The longest steady-state accounting tick was 0.513 seconds, or 1.333 seconds including admission. The memory event counters for `high`, `max`, `oom` and `oom_kill` all stayed at zero. The controller reported no errors. |

The probe used a disposable database and 20 test workers. The operator temporarily stopped the production runtime and relay while the legacy trial stayed up. Test clients reached the workers directly over loopback. All test workers stopped afterward and the production runtime resumed automatically. The production database retained the two previously revoked test records and acquired no probe registrations.

## Development acceptance

| Scope | Observable pass condition |
| --- | --- |
| Authenticated identity | A and B share one source IP and receive independent counters. A changing source IP retains its original identity and usage. Downloading profiles, opening a TCP listener and a rejected transport login leave activation and usage untouched. |
| First-use validity and expiry | The first positive authenticated traffic delta sets activation once. The earlier of the first-use deadline and an explicit absolute expiry closes the worker, including when traffic has gone idle. A restart, enable request or backward clock adjustment cannot extend a deadline. Record behavior if the clock becomes unreliable. |
| Accounting and renewal | After recording 40 bytes up and 60 down, reading the same sample twice still reports 100. A clean worker restart followed by 2 up and 3 down reports 105. An unconfirmed previous epoch, missing sample or same-epoch counter regression enters the documented conservative recovery path. Renewal retains usage by default. Explicit reset does not re-charge old counter samples. |
| Isolation of active sessions | Keep one TCP stream and one UDP exchange open per identity against a local test fixture. Disable, revoke, exhaust and expire A in separate runs. B continues exchanging traffic on the same connections. A's live traffic stops within the recorded bound and its cached profile cannot reconnect. A revoked identity stays revoked after restart. |
| Loss of enforcement | Interrupt the statistics source, terminate the controller abruptly and pause it while its workers are active. Record the longest interval until forwarding stops. Restart against its existing database and confirm that suspect usage needs explicit reconciliation. |
| Allocation and ownership | Each admitted worker owns distinct data and management listeners. Occupy a candidate port with an unrelated fixture. Starting and stopping the worker must leave that fixture intact. Repeat creation and policy changes concurrently and verify each identity retains its original port. |
| Local access and privacy | Loopback is the default for control, statistics and data listeners. The data listener cannot forward to management endpoints or private home addresses. Unknown Host, foreign Origin, ambiguous authorization and another device's credentials cannot access an admin operation. Client token rotation invalidates the old bearer and subscription token. Log capture for successful requests, rejected requests and errors contains no secret, path token, transport identifier or destination. |
| Delivery | The admin secret stays in memory. Device lists and status payloads omit profile content and credentials. Only the authenticated enrollment and rotation responses reveal a client token once. An authenticated profile download has caching disabled. The generated profile checks successfully with the target Core version and disables destination logging. |

The user portal runs in a browser. Check URL, file and QR import using synthetic profiles. Confirm that the service worker caches only the public application shell, that cached or offline data is visibly identified, and that logout clears session credentials. Verify the profile handoff to the phone's installed VPN client and observe the tunnel there.

At approximately 20 active devices, measure the longest complete sampling interval, including slow and failed workers, and the time from the first observed limit crossing until traffic stops. Report the sampling interval and stop latency separately. A measured overrun in bytes describes that run. A general byte ceiling also needs an enforced maximum traffic rate.

To repeat the independent real-engine suite on a Linux development host with OpenSSL, run the following from the worktree root. The scale case starts 20 local workers and 20 local client processes using temporary synthetic TLS material.

```sh
BYNET_TEST_XRAY=/absolute/path/to/verified/xray BYNET_TEST_SCALE=1 GOMAXPROCS=2 \
  python3 -m unittest discover -s tests -p test_bynet_review_xray.py -v
```

## Operator validation

A second full Pi reboot with the ingress fix and automatic phone reconnection remain unverified. The router ports for the new phone profiles have yet to be opened or tested from an independent WAN connection. Verify the independent stop and rollback procedure before expanding access.

On physical Android and iOS devices with sing-box Core 1.14.7, import a fresh profile, establish the tunnel through the router, verify the French exit and observe a policy cutoff. Check DNS and IPv4/IPv6 leaks, including during reconnect. For calls and Wi-Fi/cellular switching, record the tested app, transition, call duration and interruption. A sustained 20-device field test through the relay and WAN must record concurrent physical devices, traffic mix, call quality, latency, throughput and Pi resource use. Keep personal addresses and carrier identifiers out of the evidence.
