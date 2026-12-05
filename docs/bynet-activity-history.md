# Private activity history
The observer samples verified, cumulative per-device epoch counters once per
minute. It records directional deltas between observations, not the exact
time of packets, connections, or disconnects. The first observation is a
baseline, not historical usage. No recent traffic is not proof of offline
state. Policy enforcement availability and accounting/clock uncertainty are
separate. Gaps, rollback and missing data are explicitly unknown.

The source is opened read-only under a nonblocking POSIX lock that prevents
writers for the bounded SELECTs. No full source database is copied. The
history is separate, private, and never modifies quota state, credentials,
or runtime. Only internal device IDs, hashed epoch IDs, numeric counters,
time/policy observations and fixed reason codes are retained. No raw IP,
destination, payload, transport credential, token or user label is logged.
Journal output is a fixed status only. The local report() API takes an
internal device ID and returns interval data; no public endpoint exists.

Retention targets 30 days, idle observations may coalesce, and a 256 MiB
SQLite page limit fails explicitly rather than growing without bound.
Temporary rollback journals may use additional disk. If sampling is
unavailable, history cannot prove whether users transferred data in the gap.

The timer and service are a separately reviewed deployment. The existing
runtime is unchanged. Xray's online-session API was not reliable in the
local synthetic experiment with the pinned binary; an exact connected or
disconnected state is not claimed. Physical-device validation and a
private admin history view remain separate acceptance steps.


## Operational checkpoint — 2026-12-04 12:46 CET

The observer is deployed and its one-minute timer is active. The live journal
recorded intermittent `source_unavailable` results (38 failures and 605
successful samples observed before the repair). A read-only probe as the
service account reproduced actual POSIX lock contention (`EAGAIN`, 2/24
attempts). The earlier failure codes do not prove that every gap had this cause.

The deployed observer now retries only explicit nonblocking source-lock
contention (EACCES/EAGAIN), with at most five attempts and 0.8 seconds total
scheduled sleep. Each failed attempt releases its descriptor before waiting.
Unsafe paths, invalid data, WAL and other errors are not retried. Exhausted
contention continues to record an unknown interval; no historical gap is
backfilled, and the source locking and accounting policies are unchanged.

23 activity-history tests passed; the related 58-test suite passed, including
an actual separate-process writer collision and controlled release. The source
was atomically installed after checking both old and new SHA-256 digests and
saving the original root-private code at
`/var/backups/bynet-activity-history-retry-20261204-ceg_wgoi/`.
The manual 12:45:17 and scheduled 12:46:00 samples returned `recorded`.
The eight protected live service invocation IDs remained unchanged.
This short live observation is not long-term availability evidence.
Rollback, if required: verify the original backup digest
`fb5cb2e6736044cced4bd31f29fadf720065fa92f43ca8bcaf71867e4d349e8b`,
atomically restore only the original root-owned mode-0644 observer code,
and verify the observer's next run. Do not restore or edit live databases.


## Platform phase 1 development

A private administrator-only, explicitly opt-in HTTP history reader has been
added to the development backend. See the additive monitoring API contract in
bynet-control-plane-v1.md. The live observer remains unchanged. The API
projects only bounded interval evidence and observation metadata; it never
returns raw persisted snapshots, unrelated devices, or credentials. Actual
deployment requires review of the private API service's file permissions and
an explicitly selected history path. The public API must never be given that
path. This is not exact mobile tunnel connection telemetry.
