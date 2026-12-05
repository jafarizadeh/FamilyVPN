# Accounting and encrypted recovery validation — 2026-12-04 14:02 CET

## Accounting

New tests/test_bynet_crash_durability.py performs actual SIGKILL only on
its own spawned synthetic SQLite fixture process. Eight cutpoint tests
cover uncommitted/committed admission, counter sampling and recovery,
retention of both directional counters, quota holds, idempotent recovery,
activation and expiry preservation, and simulated reboot clock rollback.
The parent uses a one-way pipe rather than a shared semaphore: the first
harness hung on IPC cleanup after killing its child and was terminated and
corrected. The initial wider suite had an import-path error; the corrected
invocation with repository and tests on PYTHONPATH passed. No operational
worker was killed. Eight tests passed both on Ubuntu and on the Pi using
its installed recovery2b Python package and isolated temporary databases.
These are process crashes, not abrupt whole-host power-loss tests or proof
of reconstruction of unsampled in-memory Xray bytes.

## Encrypted recovery

Added verify_encrypted_generation to scripts/bynet_backup_envelope.py.
It accepts only the three expected private ciphertext files, bounds GPG
status and plaintext output, requires successful integrity-protected
OpenPGP decryption and the exact expected encryption-subkey fingerprint,
verifies the manifest and SQLite integrity, and validates a second scratch
restore. Scratch is private and deleted on success or exception. Deletion
is not secure erasure: an approved encrypted/RAM-backed scratch filesystem
and offline unlocked recovery key remain operator responsibilities. The
current verifier accepts the tested MDC format and rejects unknown formats;
no separate sender signature or anti-replay/freshness proof is provided.
Added six receiver-side synthetic tests (11 envelope tests total) including
wrong key/fingerprint, tampering, missing/extra/symlink files, mixed backup
generations and oversize manifest. All 11 passed on Ubuntu and Pi.

Combined accounting/recovery/bandwidth regression: 138 passed; zero
ResourceWarning. No changes to installed production code, policy, profiles,
router, firewall, service configuration or real recovery keys. No real
backup exported. Latest Pi check 14:02:15: zero failed units, core service
activation timestamps unchanged since boot, WAN guard ready, activity
history success, SQLite quick_check ok, zero nonrevoked devices/open epochs,
zero established legacy TCP sessions. Owner-LAN portal and HTTPS boundary
probe passed. Live external VPN/mobile use and real WAN change remain
unverified.

## Next operator gates

Select off-Pi storage and recovery-key custody (never send the private
key/passphrase in chat), an approved independent monitoring host and an
alert destination. Actual encrypted export and recovery need those choices.
A real power-cut test must be separately scheduled; do not interrupt the
working legacy VPN to prove storage durability. No commit/push performed.
