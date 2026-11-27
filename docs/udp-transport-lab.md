# UDP transport experiment — 2026-11-27

This is a non-root synthetic echo experiment on the dedicated Pi. The operator creates a process-scoped network namespace containing only loopback, with no default routes. A global-shaped IPv4 address is bound to loopback only; it is not contacted on the Internet. An independently digest-verified upstream sing-box 1.14.5 binary and temporary Xray TLS server use ephemeral credentials. No actual phone profile, certificate or production service is touched.

The initial Xray-client and sing-box-client attempts using local/reserved destinations did not deliver the UDP echo. Debug inspection established that Xray's built-in final rule rejected the reserved target. The successful variant retains the built-in rule and uses a global-shaped synthetic local endpoint within the isolated namespace. The negative result is an experimental limitation, not evidence that the earlier mobile TCP or UDP-DNS test failed.

## Observed results

20 sequential packets per case per path; the echo endpoint adds response delay and deterministically drops every fifth packet in impaired cases. Times are milliseconds. These are not measurements of carrier loss, Internet throughput, call quality, or network-layer impairment.

| Payload | Echo delay | Intentional drops | Direct delivery | Tunnel delivery | Direct median/p95 | Tunnel median/p95 |
|---|---:|---:|---:|---:|---:|---:|
| 160 B | 0 | 0 | 20/20 | 20/20 | 0.03/0.05 | 0.11/0.16 |
| 1200 B | 0 | 0 | 20/20 | 20/20 | 0.04/0.05 | 0.13/0.18 |
| 160 B | 40 | 4 | 16/20 | 16/20 | 40.10/40.12 | 40.20/47.37 |
| 1200 B | 40 | 4 | 16/20 | 16/20 | 40.12/40.14 | 40.30/51.45 |

No echo reply when the temporary server was stopped, with positive direct control. A fresh SOCKS UDP association through the same still-running sing-box client succeeded after the temporary server restarted. This is not a continuous call, OS kill-switch verification, or proof of automatic reconnect on mobile.

## Next steps

Keep the live external pilot closed. Before real family trials, verify fresh temporary session admission, independent credentials, current endpoint and bounded rollback. Obtain controlled repeated performance observations and actual two-way calls on the intended carrier. No domain purchase before the owner's acceptance.

To reproduce, review scripts/udp_transport_lab.py. The operator supplies a temporary verified sing-box binary and launches the script as non-root inside a disposable, loopback-only network namespace with the lab address bound to loopback. Do not bind the lab address in the real host namespace. The script refuses to run as root, with any non-loopback interface, or with a default route.
