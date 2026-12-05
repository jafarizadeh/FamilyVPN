# WAN service: OFFLINE adapter candidate

This is the deliberately limited verifier/persistence fallback, **not a deployable
service or a readiness claim**. No network, nft, systemctl, account, kernel or live
configuration calls are implemented or used in validation. The four explicit CLI
modes (`observe`, `initialize`, `refresh`, `close`) all return a fixed, redacted
`live_service_boundary_not_implemented` error and exit 2. They do not read stdin,
configuration, receipts, host boot IDs or credentials. Do not install the sample
unit boundaries below. Existing host services and the legacy path are unaffected.

## Implemented offline foundations

The existing guard and coordinator retain their default 5-second behavior. Their
optional `deployment_policy` is a separate trusted argument, not an observation
field. Its exact keys are:

```json
{
  "ucg_isolation_separately_verified_primary": true,
  "lease_ms": 180000,
  "refresh_ms": 60000
}
```

This explicit operator attestation is valid only after **separate verification that
UCG isolation is the primary protection**. The code cannot perform or establish
that verification. The lease accepts 5000–180000 ms with exactly 60000 ms refresh;
short leases can naturally expire between refreshes. Evidence remains strictly
less than 10000 ms old at planning. The absolute deadline is at most the oldest
observation plus the configured lease (never more than 180000 ms). Consensus,
validated DNS, source identity, scope and history checks still apply. The longer
lease allows an already issued kernel permit to outlive its evidence freshness;
that deliberate exposure is why the independent primary isolation is required.
No claim is made about connectivity through every restriction.

`bynet_wan_service.py` supplies:

- Exact-key config validation for `uid`, `interface`, `hostname`, `initial_home`,
  `source_bind`, and `policy` (`null` retains the short policy). Numeric address
  validation is unchanged; TEST-NET allowances exist only in mocked tests.
- Boot-bound receipt envelopes with exact config binding, the observer's fixed
  source slots, monotonic sample times, and a durable high-water mark. All samples
  must be newer than the last consumed mark. Consuming a failed consensus also
  advances that mark and retains discovered addresses. Replaying a receipt after
  reopening state fails. Old-boot receipts fail after explicit boot initialization.
- Persistent history and sticky exhaustion. Reinitialization keeps both across
  reboot, resets the clock domain only on a different boot, and rejects changed
  config. Never automatically replace missing or corrupt previously installed
  state with an empty history. Restore a verified backup or stay closed.
- A bounded, private root-state store: root-owned 0700 directory, exact 0600
  single-link regular files, path-component symlink rejection, pinned directory
  descriptor, exclusive nonblocking lock, bounded duplicate-key-rejecting JSON,
  temporary file fsync, atomic rename, then directory fsync. Keep the same lock
  through a complete future service transaction. Failure of fsync/rename must
  never be acknowledged as durable success. No durability claim covers manual
  state rollback, compromised root, or storage that lies about fsync.
- Strict full-table nft JSON checking against the candidate schema. Expected
  family/table, both sets, chain hooks/priorities/policy, UID/interface matches,
  exact expressions and per-chain rule ordering must match. Extra objects,
  rules, fields, altered verdicts and schema ambiguities fail closed. Only bounded
  metainfo and top-level numeric handles are ignored. Denied elements must equal
  persisted history; ready elements, when present, must name the expected
  interface and have bounded timeout/remaining expiry. Closed verification
  requires an empty ready set. No substring or handle-based ownership test.
- `issuance_plan` reserves 1500 ms of the lease and freshness window for a future
  bounded 1000 ms apply operation. Its returned deadline is the latest allowable
  kernel expiry, not a new lifetime to start after execution. It is an offline
  draft, not proof that issuance or post-apply checks occurred.

The snapshot dialect is synthetic. Actual nft JSON encoding, timeout units and
rounding need operator verification on the intended version before implementation
of a real adapter. Unknown encodings are rejected, never guessed. The verifier
expects the complete dedicated table listing; a caller must not filter away
unexpected objects. It intentionally does not accept a whole host ruleset.

## Required service boundary, not yet wired

A future implementation must provide these four separately constrained operations.
No executable callback runner or arbitrary command/URL option is supplied here.

1. `observe`: run as the existing `bynet-monitor` account with no capabilities.
   Verify the configured UID against that account. Use only the existing
   `HTTPSIPv4Transport` with the fixed HTTPS sources and configured numeric IPv4
   source bind. Write exactly one bounded receipt atomically to a private 0600
   file in a private observer directory. Root must open that receipt without
   symlinks, verify its owner/mode/link count and size through the descriptor,
   and copy the bytes once. Root-owned 0600 config cannot be read directly by the
   observer: implement an explicit, validated, private scope handoff. No handoff
   or receipt-file ownership reader is implemented yet. This narrow receipt
   persistence is an explicit exception to the observer library's generic
   recommendation against persisting observations; never log receipts.
2. `initialize`: root with only scoped CAP_NET_ADMIN in the deployment sandbox.
   Before runtime starts, create an absent dedicated table closed with the guard's
   initial transaction, or verify its entire structure and reconcile it closed.
   Check absence through a complete trusted listing; an error is not absence.
   Persist history before mutation; verify closure after mutation. Preserve
   existing state across reboot. Provision first state explicitly; missing state
   on an installed system is an error. Serialize all modes with the state lock.
3. `refresh`: root, no Internet access. Load root-owned bounded config/state and
   one private receipt, verify actual boot and monotonic clock provenance, consume
   it once, persist replay mark/history/exhaustion, verify the full current table,
   replan immediately before applying an atomic scoped transaction. Use fixed
   `/usr/sbin/nft`, fixed argv, no shell/environment command selection, bounded
   stdout/stderr (32768 bytes), and a hard 1000 ms execution budget. Abort and
   reap the process on timeout/output overflow. Recheck time before issuance and
   verify full structure, denied history and remaining expiry immediately after
   apply. A relative nft timeout must never extend the absolute draft deadline.
   A process timeout alone cannot prove kernel commit timing; this must be
   resolved and validated before the adapter is considered safe to deploy.
4. `close`: verify ownership/scope and issue only
   `flush set inet bynet_wan_guard ready`, then verify closure. All refresh errors
   require this closure attempt. If verification or closure fails, report failure
   without claiming closed; never delete/recreate an unverified table, clear
   denied history, modify other tables or alter routing. An earlier lease may
   remain until its kernel timeout. The external primary isolation must hold.

The existing coordinator remains an in-memory, injected-callback model. It does
not itself provide cross-process receipts, durable replay state, or post-apply
verification. The new primitives have not been wired into it as a live adapter.
Do not treat direct calls to the pure planner/issuance function as one-time
execution authorization: only the future locked persistence/apply path can supply
that property. Failed receipt envelopes raise before a draft is returned; the
future service must catch these failures and attempt scoped closure.

## Illustrative unit boundaries (not installation files)

These excerpts describe separation, not runnable units; executable paths and
lifecycle ordering still require operator design and review. A root boot
initializer must complete closed before observer or VPN runtime can start, and
must run on every boot. A persistent state directory must survive reboot; do not
use a volatile RuntimeDirectory for history. A receipt directory can be volatile.

```ini
# Root initialize / refresh / close service boundary (each separate oneshot)
[Service]
Type=oneshot
User=root
UMask=0077
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
ProtectSystem=strict
ProtectHome=yes
StateDirectory=bynet-wan-guard
StateDirectoryMode=0700
# Fixed ExecStart for the corresponding mode remains UNIMPLEMENTED.
# Limit writes to persistent state; receipt access is read-only.
# CAP_NET_ADMIN alone is not table-scoped: fixed transactions and full verification
# are required. No AF_INET or AF_INET6 in this root executor.

# Independent observer service boundary
[Service]
Type=oneshot
User=bynet-monitor
UMask=0077
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_INET
ProtectSystem=strict
ProtectHome=yes
# Fixed transport and private receipt/scope handoff remain UNIMPLEMENTED.

# Root refresh timer boundary
[Timer]
OnBootSec=60s
OnUnitActiveSec=60s
AccuracySec=1s
RandomizedDelaySec=0
# Unit=bynet-wan-refresh.service (not provided)
```

The observer needs an independent timer and must finish just before refresh;
a 60-second observer period with arbitrary phase does not establish <10-second
freshness. Missed/late observation or refresh closes or lets the lease expire.
Unit dependency ordering must enforce boot initialization and prevent runtime
startup if it fails. No unit installation, runtime changes or live validation
are authorized by these examples.

## Local validation and outstanding work

Run `python3 -m unittest tests.test_bynet_wan_guard tests.test_bynet_wan_observer
tests.test_bynet_wan_coordinator tests.test_bynet_wan_service` (one command).
Tests use TEST-NET fixtures, mocked address classification, synthetic boot IDs,
and temporary private files with simulated root ownership. They do not execute
nft or access real network/configuration. Coverage includes legacy leases,
explicit policy limits, receipt replay/reboot, history exhaustion, structural
mutation rejection, private file constraints and failed atomic replacement.

Remaining operator validation includes independently verified UCG isolation;
reviewed backup/rollback and management-access preservation; actual nft JSON and
atomicity/timeout semantics; process crash and power-loss recovery; capability,
filesystem and address-family confinement; account/source/interface binding;
observer timing and private handoff; automatic closure and post-apply checks;
boot ordering; and real external-network behavior. None is claimed tested here.
