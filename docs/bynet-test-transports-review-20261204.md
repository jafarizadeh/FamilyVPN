# TEST-only transport candidates — 2026-12-04

Status: laboratory prototypes; not exposed on the operational server.
The owner wants additional selectable test-only protocols to compare
connectivity and speed. Preserve the existing family VPN, six registered
accounts, usage records, six open epochs and management access.

## Actual laboratory results

Pinned Xray 26.11.9 and Sing-Box 1.14.7 on the development Ubuntu host,
inside a fresh network namespace with only loopback, a documentation-range
synthetic HTTP/UDP fixture, disposable keys and no default route.

| Label | Mobile core schema check | TCP transfer | UDP echo | Positive Xray user counters | Wrong credential rejected |
| --- | --- | --- | --- | --- | --- |
| TEST VLESS TLS (baseline) | Pass | Pass | Pass | Pass | Pass |
| TEST VLESS No TLS (isolated only) | Pass | Pass | Pass | Pass | Pass |
| TEST Shadowsocks 2022 | Pass | Pass | Pass | Pass | Pass |
| TEST WireGuard | Pass | Fail | Not established | Not established | Not established |

Three small 2 MiB loopback HTTP transfers were timed per passing case.
The first run gave medians of approximately 1628, 2339 and 2327 Mbit/s,
respectively. These numbers characterize tiny synthetic transfers on a
desktop, not Pi throughput, mobile performance or real WAN speed. They
are not a basis for selecting the production transport.

Additional WireGuard-only experiments used a standalone Sing-Box peer,
then two fresh namespaces linked only by a private synthetic veth pair.
Both the Sing-Box and Xray server combinations accepted the configurations
but failed to transfer the synthetic HTTP payload. Do not infer universal
WireGuard incompatibility or claim the cause is established.

All temporary lab engines and namespaces were cleaned up. The lab rejects
execution as root, unexpected interfaces/addresses or a default route.
The server routing permits only the synthetic fixture addresses and ports.
No live profile, identity, keys or account data are used.

## Reproducible development test

See scripts/bynet_test_transport_lab.py. The operator creates the isolated
namespace and supplies the existing reviewed pinned binaries; the script
does not create host networking or install packages. Options are TEST-all,
TEST-vless-tls, TEST-vless-no-tls, TEST-shadowsocks, and TEST-wireguard.
No-TLS is intentionally restricted to the lab.

## Operational gate

The current runtime has one owner and a per-device VLESS/TLS worker.
Ingress is a TCP relay with a durable admission gate; the existing
public VPN port range is not configured for UDP admission. A protocol
selector in the live API alone would issue a nonworking profile.

Shadowsocks 2022 is the first validated candidate for a managed test
transport, not yet a deployable profile. Complete the protocol-specific
worker, fingerprint/admission binding, quota/expiry/revocation tests and
a compatible migration or independently isolated test service. For a
WireGuard public test, first resolve the actual data-transfer failure
and validate UDP ingress, then verify accounting and cutoffs. The
plain VLESS case must not be published as an unencrypted WAN trial.

A restart of the current runtime could close active epochs and cause
conservative finite quota reservations; do not make that change merely
to enable test options. Independent test ports would require reviewed
firewall/NAT/route coordination on both routers. No such change was made.
The old operational panel and its default/direct-IP modes remain intact.
No new live profile or TEST account was created in this task.
No commit or push.
