# WAN observation collector (offline development)

`scripts/bynet_wan_observer.py` adds trusted acquisition for the existing pure
WAN guard planner. It does not enforce anything, install services, change rules,
read router configuration, or contact a router. The planner is unchanged.
Development and verification use synthetic transports, wire responses and clocks
only. Endpoint availability and behavior have **not** been tested live.

## Fixed sources and transport

The two IPv4 reflectors are ipify (`api4.ipify.org`) and AWS
(`checkip.amazonaws.com`), selected as separately operated services. The two
DNSSEC validating DoH services are Cloudflare (`cloudflare-dns.com/dns-query`)
and Google (`dns.google/resolve`). Service IDs and HTTPS paths are fixed in
code; callers cannot supply URLs, ports, commands, headers or proxy settings.
The resolver bootstrap constants are public service infrastructure addresses,
not discovered home/device addresses or operational configuration.

Every TCP socket is explicitly `AF_INET` and binds the caller's canonical local
source IPv4 before connecting. Wildcard, loopback, link-local, multicast,
reserved and IPv6 sources are rejected; private unicast egress sources are
allowed. Reflector endpoint discovery also travels over source-bound HTTPS to
the fixed Cloudflare resolver: no system DNS lookup or UDP DNS socket is used.
That lookup accepts up to eight direct public A records and rejects aliases;
it tries only the first address. Failure causes missing proof, with no fallback.
Bootstrap lookup does not require AD because the reflector connection separately
authenticates its hostname through TLS. Bootstrap dependence on Cloudflare is
an availability dependency, not an extra independent reflector.

TLS uses the platform trust store with mandatory certificate and hostname
verification and TLS 1.2 or newer. No caller-supplied SSL context is accepted.
The separately invoked transport may therefore load normal platform CA trust;
the offline tests mock that context and read no live trust/settings files.
HTTP uses direct sockets, never environment proxies or HTTP CONNECT. Redirects,
non-200 statuses, content compression, conflicting length/framing headers and
oversized/truncated bodies fail. Each service call has a 1.5-second absolute
network deadline, including reflector bootstrap and its final request. Each
response is capped at 8 KiB decoded body and 32 KiB wire data including headers
and chunk framing. The collection budget is 8 seconds; expired observations
cannot become proof. No retries occur. A trusted clock and OS timeout behavior
are assumptions; this is not a hard real-time scheduler.

## Validation and planner contract

The collector requires a canonical lowercase DNS hostname. Resolver requests
explicitly ask for A records with DNSSEC requested and checking enabled.
Responses must contain successful integer DNS status, `TC: false`, `CD: false`,
and boolean `AD: true`. The question must be exactly one matching name/type A;
the answer must be exactly one matching public IPv4 A record, with a valid TTL.
A terminal DNS root dot is accepted; no other name normalization is performed.
CNAME chains, additional answer records, empty answers, mismatching questions,
IPv6, malformed values, JSON duplicate keys (including nested keys), and
nonstandard JSON constants fail. AD is a trust assertion from the authenticated
resolver; the collector does not independently verify DNSSEC signatures.

`collect(hostname, source_ipv4, *, transport, clock=monotonic_ms)` returns exactly:

- `now_ms`: monotonic integer milliseconds.
- `reflectors`: two records containing `source`, `address`, `observed_ms`.
- `resolvers`: two records containing `source`, `answers`, `ad`, `qname`, `qtype`,
  `observed_ms`.

The transport is required explicitly. Production-shaped code provides
`HTTPSIPv4Transport()`; tests inject a callable returning synthetic response
bytes for `(service_id, hostname, source_ipv4, timeout_seconds)`. An injected
transport is trusted code, responsible for authentication, bounds and provenance;
an arbitrary callback cannot establish trustworthy real observations.

Sample times precede each service request, conservatively including bootstrap
latency. A clock rollback, clock exception or exhausted collection budget
invalidates timestamps throughout the batch. Individual failed observations
retain their fixed slot with `address: null` or `answers: []`, `ad: false` and a
null timestamp. No error details enter the result. The planner interprets missing
proof as closed. Disagreeing valid addresses are retained for the planner's deny
history and prevent readiness. Invalid input similarly cannot produce readiness.

Merge the returned three fields into a separately validated planner request;
all other trusted inputs (scope, initial address, history and exhaustion state)
remain the caller's responsibility. The two modules use the same monotonic
millisecond domain and 10-second freshness limit. Refresh `now_ms` from that
same clock immediately before planning if any delay occurs. Do not reuse receipts
across reboot, clock replacement or untrusted storage. A frozen or dishonest
injected clock cannot be detected reliably; the platform monotonic clock is part
of the trust boundary. Receipts and planner artifacts contain addresses and
identifiers: keep them in trusted memory, out of CLI status, logs and tracked files.

The CLI deliberately performs no collection and reads no input/settings files.
`python3 -B scripts/bynet_wan_observer.py` prints only
`{"enforcement": false, "ok": false, "status": "offline_only"}` and exits 2.
It has no live/enable/render option and never echoes supplied arguments.
Library acquisition requires a separate explicit integration; this task has not
authorized or implemented activation.

## Offline verification and remaining operator work

Run the collector and unchanged planner tests together:

```sh
python3 -B -m unittest discover -s tests -p 'test_bynet_wan_*.py' -v
```

Tests use TEST-NET fixtures with a test-only global-address classification mock,
and separately check the real validator. Socket/TLS mocks exercise IPv4 binding,
authenticated hostname selection, proxy independence, redirect refusal, deadlines
and wire limits. Planner integration covers successful consensus, disagreement,
missing/negative proof and stale times. No external network or kernel tests run.

**Readiness observations are not enforcement.** A ready plan says nothing about
installed firewall rules, router isolation, the selected source's actual WAN
path, NAT, alternate routing, forwarding, IPv6 or offload behavior. Binding a
source address does not bind an interface or prove which physical WAN carried it.
Independent operators do not imply independent network paths or immunity to
compromised trust stores/resolvers.

**This cannot eliminate the WAN-change/hairpin race.** The WAN can change after
any sample or before application of a plan; polling and short leases cannot
close that gap. Before activation the operator must validate separate router
isolation/hairpin prevention and any WAN-change interlock, preserve management
access and home services, and have an inspected backup, rollback and post-change
verification plan. Endpoint/API behavior, source routing, DNSSEC rejection,
timeouts and certificate failure need separately authorized external-network
validation. No claim is made that this works through every network restriction.
