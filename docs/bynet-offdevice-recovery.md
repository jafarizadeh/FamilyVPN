# Encrypted off-device backup candidate — 2026-12-04

The existing local backup service remains unchanged. This candidate encrypts
only an already verified two-database backup generation and its manifest, using
GnuPG and an explicitly pinned encryption-subkey fingerprint. It does not
create keys, transmit files, restore production state, schedule an export, or
cover complete host/configuration/credential disaster recovery. No real backup
was exported during this work.

## Candidate boundaries

scripts/bynet_backup_envelope.py is an importable offline candidate, not an
installed production CLI. The caller must use separate owner-controlled private
0700 source, destination and GnuPG directories. Verify the encryption-subkey
fingerprint independently; the sending keyring must contain only the required
public key and no recovery private key. The owner retains a passphrase-protected
recovery key outside the Pi and separately protects its recovery material.
Do not place keys in Git, chat, logs or the backup source directory.

The function takes a nonblocking shared lock on the existing backup lock,
verifies the manifest and both SQLite files, encrypts the three exact filenames
with GPG (no implicit recipient, no key lookup, no plaintext staging in the
export directory), re-verifies the generation, and atomically publishes a new
private ciphertext-only directory. It uses a separate export lock, refuses
overwrite, and does not prune previous generations. The trusted operator must
review failure behavior and disk bounds on the target Pi before deployment.
No custom cryptography is used.

Encryption and ciphertext hashes alone cannot establish recovery: after
transport to the approved off-device destination, decrypt each fixed filename
into a new private scratch directory on an approved recovery host and require
successful GPG integrity checks. Reconstruct the original generation directory
name, verify its manifest and SQLite integrity using bynet_backup.verify_generation,
and run verify_restore to a second fresh scratch location. Never replace live
accounting from a backup without separate reconciliation. Keep verified
previous generations if an export or transport fails. GPG encryption provides
confidentiality and integrity but this candidate does not add a separate sender
signature or freshness proof against replay of an old encrypted generation.

## Synthetic acceptance

Actual GnuPG test with disposable recipient and public-only sender keyrings:
encrypted backup files decrypted and passed manifest/hash/SQLite verification,
scratch restore preserved synthetic usage 123, wrong key and modified
ciphertext were rejected, missing/invalid recipient and duplicate publication
were rejected. Temporary keys were test-only and never deployed.

## Outstanding owner decisions and gates

Select an off-Pi storage destination and recovery-key custody arrangement.
The encrypted copy should survive Pi storage failure; a second location outside
the home protects against household-wide loss. No cloud account is chosen or
charged by this design. Validate actual key recovery, transfer completeness,
retention and an alert on failed exports before unattended production scheduling.
A separate reviewed plan is still required for full-system recovery, actual
power loss and reconciliation of uncertain accounting.

Target Pi synthetic validation: five encrypted-envelope tests passed on GnuPG 2.4.7 and Python 3.13.5; lock contention and interrupted export were also tested. No live data or production keys were used.


## Receiver-side validation — 2026-12-04

The candidate now includes verify_encrypted_generation for a disposable
private recovery exercise with an explicitly pinned subkey. It requires
GPG DECRYPTION_OKAY, GOODMDC and matching DECRYPTION_KEY status, bounds
output/status, verifies hashes and SQLite, performs a second scratch restore
and deletes temporary files. Requires an approved encrypted or RAM-backed
scratch filesystem and unlocked recovery key. Only the tested MDC format
is accepted; no sender authentication or freshness guarantee. Eleven
synthetic envelope tests pass on Ubuntu and Pi. Actual export remains
blocked on destination and owner-controlled key custody.

Owner-approved Ubuntu destination and local key ceremony: see [Ubuntu checkpoint](bynet-offdevice-ubuntu-checkpoint-20261204.md). Actual key enrollment, encrypted transfer, recovery acceptance and scheduling are pending.
