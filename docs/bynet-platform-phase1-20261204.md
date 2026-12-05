# ByNet platform phase 1 — management and monitoring API

Scope: additive backend changes in the development branch following owner
approval. Standard sing-box clients remain temporary; the final ByNet app will
use a maintained VPN engine and separately authenticated client telemetry.
No production service changes or actual profile issuance in this phase.

## Implementation

- Transactional server-time validity fields; independent policy, enforcement,
  traffic activity and unknown phone tunnel status.
- Private opt-in history reader and administrator GET route, bounded to 120
  recent intervals; no raw identity or secrets, no public exposure.
- Real synthetic SQLite/HTTP authorization tests and strict history projection
  tests. Missing observations and uncertainty remain explicit.
- No schema migration, changes to quota enforcement, network rules, credentials
  or existing profile format.

## Remaining

Admin UI history chart and delivery QR, user portal time fields and bounded
automatic refresh belong to the next UI increments. Actual connection and
disconnection evidence is not provided by a stock sing-box profile; a future
native app can report local TUN state with authenticated heartbeat. Even then,
client telemetry is separate from server-confirmed traffic and policy.

Before deployment review immutable release, unit permissions, rollback and
mixed-version compatibility. Then create bounded independent test profiles and
validate the actual Android/iOS import, HTTPS trust, traffic, validity and
revocation while preserving the old FamilyVPN service.

## Validation checkpoint

Full offline suite: 785 tests run, 776 passed, 9 skipped, zero failures,
zero ResourceWarning. The state/HTTP/history-focused suites passed 83 tests.
The development changes are not yet installed on the production server.
