# Offline bynet WAN guard planner

`scripts/bynet_wan_guard.py` is a standard-library, pure validator and nft batch
planner. It never obtains observations, resolves DNS, discovers users/interfaces,
reads configuration files, executes commands, or changes the kernel. Its CLI reads
one bounded JSON object from standard input. This development tool must use
synthetic fixtures only; do not supply real operational addresses or credentials.

The proposed guard adds an independent `inet bynet_wan_guard` table. Its output
filter hook has priority 10 and an accepting base policy. Exactly one rule jumps
to the guarded chain for IPv4, the supplied numeric service UID, and the supplied
output interface. The chain drops every retained home address first, returns only
while that interface is in a kernel timeout set, and otherwise drops. A return
only passes this guard; it cannot override a drop in another chain/table. There
is no established-connection exception. Other UIDs, other interfaces, and IPv6
do not enter this chain. `lo` is rejected as the configured data interface;
loopback on `lo` is unaffected. The planner cannot determine whether another
interface name refers to a loopback device: a trusted operator must verify it is
the explicit IPv4 data egress interface and that the UID belongs to `bynet`.

Existing runtime denies, host nft denies, legacy behavior, and profiles remain
necessary and untouched. Never reset profiles or clear faults to make migration
appear safe. An existing denial of the initial home IPv4 must remain enforced.

## Input contract

The library entry point is `plan(request)`. Required fields (unknown fields are
rejected):

| Field | Contract |
| --- | --- |
| `mode` | `initial` or `update` |
| `uid` | Integer 1 through 4294967294, explicitly mapped to `bynet`; no username lookup |
| `interface` | 1–15 ASCII letters/digits/underscore/dot/hyphen, starting with letter/digit; not `lo` |
| `hostname` | Exact canonical lowercase DNS name, at least two labels; no final dot |
| `initial_home` | Canonical global unicast IPv4 string, permanently retained |
| `history` | Unique list of at most 64 previously retained global IPv4 strings; update must include `initial_home` |
| `history_exhausted` | Boolean, initially false; carry forward `next_history_exhausted` without clearing |
| `now_ms` | Trusted monotonic integer milliseconds, 0 through 9007199254740991 |
| `reflectors` | Exactly two receipts: `source`, `address`, `observed_ms` |
| `resolvers` | Exactly two receipts: `source`, `answers`, `ad`, `qname`, `qtype`, `observed_ms` |

Each `source` is a distinct 1–32 character lowercase identifier, starting with a
letter, followed by letters/digits/underscore/hyphen. All four IDs must differ.
Each resolver must return exactly one A address, `ad` must be the JSON boolean
`true`, `qname` must equal `hostname`, and `qtype` must equal `A`. All four
addresses must agree. IPv6, noncanonical IPv4, private/shared/documentation,
loopback, link-local, reserved, unspecified, and multicast addresses are rejected
using `ipaddress` plus explicit unicast checks. No optional test bypass exists
in production code.

Receipt times must share the planner's monotonic clock domain, be no later than
`now_ms`, and be less than 10 seconds old. A lease is at most 5 seconds and never
longer than the remaining freshness of the oldest receipt. These are elapsed
times, not Unix timestamps. Reusing the same receipts with advancing `now_ms`
cannot extend readiness beyond their freshness window. Restart/reboot clock
changes require new receipts; persisted monotonic timestamps are not reusable.

The caller must independently obtain reflector results **from the home WAN**,
and obtain the DNS responses through two trusted DNSSEC validating resolvers.
Reflecting the remote VPN client's address would prove the wrong thing. Distinct
source strings alone do not prove independent acquisition. This module checks
receipt consistency, not signatures, DNSSEC chains, resolver configuration, or
transport authenticity. An AD flag in untrusted JSON is not DNSSEC evidence.
The trusted collector must authenticate resolver responses, ensure validation
was enabled, and attest source provenance. No such collector is implemented here.

## Failure, history, and atomic rendering

Malformed, missing, stale, future, mismatching, or nonvalidated observations
produce a deny-only batch, with no readiness element. Valid address candidates
in rejected receipts are conservatively retained, including a conflicting current
address, when capacity permits. Supplied history and the initial address are
never evicted. On capacity overflow the previous history is retained, no lease
is issued, and exhaustion is latched in `next_history_exhausted`. Overflow
candidates cannot all fit; the entire scoped flow stays denied. Do not clear the
latch or trim history to resume service. This requires separate operator review.

Invalid trusted fields (such as corrupt history, scope, or clock) raise
`ValidationError`: no replacement batch is generated because safe state cannot
be inferred. An already installed lease can remain active until it expires.
This is bounded fail-closed behavior, not instantaneous revocation on planner
failure. Before initial installation there is no protection from this guard.

Initial rendering uses exclusive `create table`, then creates bounded sets,
chains, rules, deny elements, and optionally one readiness element with an
explicit millisecond timeout. It must fail if the table already exists. Update
rendering flushes **only this table's two sets**, restores the complete deny
history, and optionally adds the lease. It never flushes the ruleset, changes
other tables, or weakens an existing deny. Both forms are single newline-delimited
transaction payloads. A future executor must submit the entire payload as one
atomic nft transaction, never as separate commands. An unsuccessful atomic
update leaves old state intact; its old lease still expires.

The timeout set's logical membership expires in the kernel even if userspace
stops. Garbage collection timing must not be used as the authorization check.
When readiness membership is absent, the last guarded-chain rule drops IPv4
packets matching the UID/interface, including previously established flows.

Updates assume the owned table was installed by this exact schema, with the
same UID/interface. The planner cannot inspect or verify that assumption. A
future trusted executor must verify ownership/schema/scope, serialize planners,
reject stale/replayed batches, and persist the full returned history and sticky
exhaustion state reliably. There is no state store, synchronization, or executor
here. Callers must never omit old addresses or roll back history. A wrong scope
can leave the intended traffic unguarded.

Timeouts are relative to kernel installation, not planning time. An executor
must account for planning/application latency against `valid_until_ms`, shorten
the timeout or regenerate with fresh time/proof, and reject expired plans. Simply
applying a delayed rendered batch can extend permission beyond evidence freshness.
The offline planner cannot enforce application timing or detect clock rollback
between calls; trustworthy monotonic time and replay protection are caller duties.

## Output and offline validation

Default CLI output is a deterministic JSON summary: readiness, lease duration,
validity bound, fixed reason codes, history count, and exhaustion state. It omits
addresses and never echoes input or exception text. `--render` explicitly adds
the address-bearing `batch` and `next_history` for fixture inspection; those are
artifacts, not safe operational logs. The library result also includes those
artifacts. No shell is involved, and all values interpolated into nft syntax are
strictly constrained. CLI input is capped at 16 KiB, duplicate JSON keys are
rejected, and exit status is 0 for a ready plan or 2 for denial/invalid input.
A ready plan is not evidence that any transaction has been installed.

Run only the focused, offline tests:

```sh
python3 -B -m unittest discover -s tests -p test_bynet_wan_guard.py -v
```

The tests use TEST-NET addresses with a fixture-only mock of global-address
classification, and separately check that the real validator rejects those
addresses. They exercise initial/update rendering, scope and deny precedence,
timeout/default-drop structure, failure/mismatch, freshness boundaries, strict
parsing, history exhaustion, and deterministic redacted output. They do **not**
parse batches with nft, run a kernel ruleset, or prove kernel behavior. No live
network tests, live configs, profiles, credentials, or public addresses are used.

## Remaining deployment limits

Polling cannot eliminate the IP-change detection race. Between a WAN change and
new proof, an old lease may still pass traffic to the new home address because
that address is not yet in history. Even unanimous fresh proof can become stale
immediately after collection. Deployment requires a trusted WAN-change interlock
that closes the guard before traffic can use the changed address, router-side
hairpin prevention covering the relevant paths, or explicit operator acceptance
of this residual risk. This planner does not implement either protection.

This guard alone cannot guarantee full migration or connectivity through every
restriction. It covers only local output for one UID, one interface, and IPv4;
forwarded traffic, IPv6, alternate interfaces, privileged rule changes, routing
changes, destination translation, and offloaded paths require separate analysis.
Unprivileged consumers must not be able to alter scope/state or mint receipts.

Before a separately authorized deployment, the operator still needs an inspected
backup, rollback plan preserving management/home services, isolated kernel
validation of syntax and timeout support, atomic failure/expiry and established
flow tests, UID/interface mapping verification, rule ordering/NAT/path inspection,
and external-network WAN-change/hairpin/migration tests. No deployment or kernel
compatibility claim is made by the local tests.
