# ByNet SQLite backup candidate (offline only)

This is an uninstalled local development candidate. No production backup,
service activation, network test, hardware inspection, or deployment has been
performed. Run the synthetic checks from the repository:

```sh
python3 -m unittest tests.test_bynet_backup -v
```

The CLI accepts no arguments or environment path overrides, requires root, and
prints only `backup complete` or `backup failed` with exit status 0 or 1.
Do not run it in development: tests call the function with synthetic paths and
an injected UTC clock. It only opens these two production databases:

- `/var/lib/bynet/state/state.sqlite3`
- `/var/lib/bynet-activity-history/history.sqlite3`

The destination is fixed at `/var/backups/bynet-daily`. The operator must
provision it as root:root, mode 0700, on a local filesystem supporting SQLite
locks, atomic rename, and fsync. Files are mode 0600. The Python entrypoint is
proposed at `/opt/bynet-backup/bynet_backup.py`. Unit files are review templates;
no installation commands are executed here. The daily timer is persistent and
can run a missed backup after boot.

## Backup and retention

A nonblocking exclusive flock serializes backup processes. SQLite connections
to sources are read-only and use the online backup API; only DELETE rollback
journal mode is supported. WAL and other journal modes fail closed. Sources
remain live databases; there is no raw database file copy. Recovery requiring
writes cannot be performed by this reader. SQLite files can themselves contain
sensitive state, so backups must remain root-private. No separate key, token,
credential, profile, configuration, or directory contents are copied.

The databases are snapshotted separately. There is **no cross-database
transaction** or claim of matching logical instants. Each output must pass
`PRAGMA quick_check`. The manifest contains only format version, UTC timestamp,
fixed database filenames, byte sizes, and SHA256 hashes. It contains no source
paths, addresses, or device identifiers. Hashes detect accidental alteration;
they do not authenticate against someone who can replace the manifest.

A mode-0700 staging directory resides inside the destination. Database files,
manifest, and stage directory are fsynced before atomic directory rename; the
parent is then fsynced. UTC microseconds plus a random suffix give unique names,
including repeated timestamps. Completed generations are checked again after
publication. Only after success are older verified generations removed, retaining
the newest seven by UTC generation name. The lock and validated root-private
destination protect retention from cooperating concurrent runs. Clock rollback
can affect timestamp ordering; operators must ensure a sane UTC clock.

Every published generation is validated before starting. Unexpected names,
symlinks, hard links, unknown contents, invalid private permissions, corrupt
databases or manifests fail closed and remain available for inspection.
Interrupted unpublished stages and retired directories are cleaned only if
they have the exact generated name, private ownership and allowlisted
regular single-link files. Retention atomically renames an old verified
generation before removing its expected files. No recursive deletion is used.
A failed new backup cannot prune the preceding known good generations.

Bounds are 256 MiB per database, 100 busy/locked backup callbacks, and a shared
180-second monotonic work deadline. Backup advances in 64-page batches with
10 ms busy sleeps. The candidate unit has a 210-second timeout and 256 MiB
file limit. A real I/O stall or disk-full scenario needs separate validation.

The service runs as root with only DAC read/search capability, a protected
system filesystem, one writable backup directory, hidden known credential
directories, private network namespace, denied IP access and network syscalls.
It requires Linux `/proc/self/fd`. Inputs are opened with component-by-component
no-follow checks and SQLite receives an already opened descriptor. The source
folders must be controlled by trusted local writers: this is not a defense
against a privileged process racing SQLite sidecar replacement. Existing
sidecar symlinks are rejected; SQLite still manages its own journal access.

## Restore verification and remaining acceptance

`verify_restore(generation, scratch)` checks the generation and uses the SQLite
backup API to create verified copies in a **new** private scratch directory.
Tests use only synthetic fixtures and confirm quota usage remains 123. The
function refuses an existing scratch directory; it never replaces a live DB,
alters quota, merges counters, or silently refunds usage. It leaves the scratch
directory for inspection. Production restoration needs a separate reviewed
operator procedure, accounting reconciliation, inspected backup, rollback plan,
and post-change verification. Rolling back accounting state can otherwise
restore spent quota; this candidate does not authorize that action.

Remaining real-world validation includes installed paths and ownership, source
permissions and actual journal modes, concurrent writer behavior, source and
backup sizes, unit hardening compatibility, timer scheduling, disk-full and
interruption behavior, retention recovery, filesystem durability and a reviewed
restore exercise. Local synthetic tests are not external-network or actual
power-loss tests. Root-private local snapshots do not cover credentials,
configuration, whole-system disaster recovery, off-device storage, host/disk
loss, or actual power-loss guarantees.


## Operational checkpoint — 2026-12-04 12:46 CET

The reviewed backup service is installed and the daily timer is enabled and
active. The deployed program matches the repository SHA-256. A manual service
invocation completed successfully at 12:46:02 CET. Both existing generations
passed manifest SHA-256 and SQLite quick-check verification; the newest contains
two database snapshots totaling 1,310,720 bytes. A restore into a new private
scratch directory passed and the known scratch files were removed. The live
source databases were not restored or modified by this exercise. Daily
automatic timer invocation remains to be observed; its next scheduled run is
2026-12-05 00:00 CET. Backup copies are still on the same Pi storage device.
No off-device backup or full-host restore is claimed.
