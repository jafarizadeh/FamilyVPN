# Offline maintenance preflight

`scripts/bynet_maintenance_preflight.py` provides a read-only aggregate observation
before considering a planned runtime restart or transport certificate migration.
It performs no runtime action, constructs no `Store`, and changes no policy,
accounting, guard, ingress, certificate, or network configuration. Development
validation uses synthetic SQLite fixtures only. Do not copy production databases
into this repository or run this development task against real state.

## Invocation and output contract

The single argument must be an explicit absolute filename ending in
`state.sqlite3`. There is no default discovery, directory search, or environment
configuration. Example syntax (placeholder only):

```text
python3 scripts/bynet_maintenance_preflight.py /absolute/synthetic/state.sqlite3
```

Every invocation returns one JSON object with the following fixed fields:

| Field | Meaning |
| --- | --- |
| `schema_version` | Output format version, always `1` |
| `status` | `BLOCKED` or `NO_OPEN_EPOCHS_OBSERVED` |
| `maintenance_authorized` | Always `false` |
| `concurrent_admission_may_race` | Always `true` |
| `error` | `null`, `INVALID_INPUT`, `UNSUPPORTED_SCHEMA`, `UNSUPPORTED_JOURNAL`, or `READ_UNAVAILABLE` |
| `counts` | The fixed aggregate fields below; all `null` on error |
| `recent_traffic` | Always `{"reliable": false, "profiles": null, "reason": "TRUSTED_RECENCY_UNAVAILABLE"}` |

The count fields are:

- `open_epochs`: every epoch with `closed=0`, including disabled or revoked owners.
- `finite_quota_open_epochs`: open epochs whose owner has a finite quota.
- `timed_unactivated_open_epochs`: open epochs whose owner has a duration limit
  and no activation timestamp. These may overlap finite-quota epochs.
- `faulted_nonrevoked_profiles`, `time_faulted_nonrevoked_profiles`, and
  `uncertain_nonrevoked_profiles`: respective stored flags for nonrevoked profiles.
- `affected_nonrevoked_profiles`: the union of those three fault/uncertainty sets,
  without double counting; includes profiles without an open epoch.
- `mismatched_epoch_references`: invalid nonnull device-to-current-epoch references
  plus epochs with missing owners or open epochs not referenced by their owner.
  Wrong owners, closed current epochs, multiple open epochs for one owner, and
  orphan closed epochs are detected. A conflict can count in both directions;
  this is a reference count, not a distinct profile count.
- `invalid_state_rows`: rows with malformed identity/reference types, policy or
  fault fields used by these queries, invalid closed flags, or contradictory
  closure timestamps. This is not a full accounting or database integrity audit.

Any open epoch, reference inconsistency, invalid row, or inspection error produces
`BLOCKED`. Existing fault counts alone do not imply an open epoch: they remain
visible even when the status is `NO_OPEN_EPOCHS_OBSERVED`. That status never means
healthy service, safe maintenance, or permission to restart. Exit codes are `0`
for that observation, `1` for observed blockers, and `2` for inspection errors.
Do not use exit code zero as a deployment gate that automatically restarts services.
No output includes labels, identifiers, timestamps, raw paths, exception text,
credentials, or configuration values. IDs are used only inside SQL joins/counts.

## Read boundaries

The tool checks SQLite schema version 1 and the expected four table shapes and
primary keys, then reads aggregate counts in one explicit transaction. It opens a
percent-encoded SQLite URI with `mode=ro`, enables `query_only`, and disables trusted
schema behavior. Busy waits are capped at 200 ms; a monotonic one-second deadline
and progress callback bound SQL work. These are SQLite execution bounds, not a
hard deadline for a hung filesystem or operating-system call.

The final path component must be a regular file, never a symlink. Header access
uses `O_NOFOLLOW`; file identity is checked before and after the database read.
The containing directories and filename must remain under operator control for
the entire observation. These checks do not prove safety against adversarial
concurrent pathname replacement, parent symlinks, or journal-mode changes.

Only ordinary rollback-journal-format databases without existing `-journal`,
`-wal`, or `-shm` sidecars are supported. SQLite read-only WAL access can still
create or modify shared-memory files, so WAL headers and all sidecars (including
dangling symlinks) are rejected before SQLite opens. The tool does not recover,
checkpoint, convert, copy, or repair databases. Do not remove sidecars or change
journal mode to make this check pass. `immutable=1` is deliberately not used:
ignoring concurrent changes/locking would undermine the observation.

Schema 1 stores cumulative samples and wall-clock last-seen values, not a complete
traffic history with independently verified recency. This offline tool does not
establish boot/clock provenance. Accordingly, recent traffic is unavailable;
neither a positive cumulative counter nor a recent-looking timestamp is reported
as reliable recent traffic. Zero counters or absent recent traffic never prove
quiescence.

## Maintenance decision and rollback boundaries

On `BLOCKED`, postpone planned restart or transport migration and have the operator
review the accounting/admission lifecycle through the established operational
process. Do not manually clear current-epoch pointers, close epochs, reset quota,
clear faults, edit SQLite, or relax guard rules to obtain a passing observation.

`runtime._stop` and `Store.close_epoch` deliberately retain conservative behavior.
A successful pre-stop sample is a measured lower bound: packets can pass after
that sample and before the data path has stopped. That unknown final tail can
consume the remaining finite allowance, so it remains reserved; first traffic
in that tail can also activate a timed profile, requiring a time fault when its
activation cannot be established. A final sample alone is not proof of complete
accounting or quiescence, even if it reports no change.

Before a future operator-authorized maintenance operation, quiescence needs
independent evidence that admission is prevented throughout the maintenance
window and that no live data path or accounting epoch remains. This tool neither
creates nor proves that condition. A new admission can race immediately after
the snapshot. Missing runtime state or an empty database is also insufficient
proof about running processes. Review outstanding fault counts separately.

Device-specific work requires an inspected backup, rollback plan, and post-change
verification that preserves home services and management access. Certificate or
configuration rollback is separate from accounting recovery: reverting files
cannot undo a stop's unknown tail, release reserved quota, or justify clearing a
time fault. Restoring stale accounting state could grant already-consumed credit.
No backup, deployment, rollback, or policy repair is performed by this utility.

## Validation and external acceptance

Run the focused synthetic suite from the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p 'test_bynet_maintenance_preflight.py' -v
```

The suite covers empty/open/mixed epochs, finite and first-use timed policies,
fault counts, inconsistent references/schema, bad paths, symlinks, WAL rejection,
read-only enforcement, snapshot locking, timeouts, redaction, and unchanged files.
These are local tests, not evidence that a restart or certificate migration works.

Real acceptance remains a separate operator task on an external phone network:
verify trust and connection after any authorized migration, reconnect behavior,
policy/accounting enforcement, and preservation of home services and management
access. Record redacted evidence and rollback outcomes. Neither this preflight
nor local tests promise connectivity through every network restriction.
