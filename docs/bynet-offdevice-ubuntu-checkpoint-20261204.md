# Owner-approved Ubuntu off-Pi backup — 2026-12-04

The owner approved Ubuntu Desktop as first backup destination, daily cadence
and seven retained generations. A private 0700 directory tree was created
under ~/.local/share/bynet/offdevice-backup with generations, incoming and
recovery-keyring directories, outside Git. No live database, private key or
credential copied; directories empty at this checkpoint.

## Owner key ceremony

Run locally in the Ubuntu terminal, not sudo or a remote agent session:

    python3 ~/Desktop/FamilyVPN-Development/scripts/bynet_prepare_recovery_key.py

Confirm YES at the prompts and choose a strong nonempty passphrase directly
in the GnuPG prompt. The helper uses a dedicated keyring, generates an Ed25519
certification key and cv25519 encryption subkey with two-year expiry, refuses
unexpected/expired keys, and exports only recipient-public.asc and
recipient.json (public fingerprints). The private key remains on Ubuntu.
Never paste the passphrase or private key into chat. Arrange a protected
separate recovery-key copy under owner control before relying on backups.
The script does not programmatically attest passphrase strength; the owner
confirms it locally. A partially completed key ceremony can be resumed if
the existing keyring matches the exact expected shape. Unexpected content
fails closed. The successful marker is BYNET_RECOVERY_KEY_READY.

## Receiver candidate

scripts/bynet_offdevice_receive.py computes a fixed ciphertext transport
receipt and verifies bounded, private files before atomically publishing a
new generation. Bundle shape: transfer.json plus an inner directory whose
name equals the generation name and contains exactly the three GPG files.
The inner directory works with the existing encrypted recovery verifier.
Retain newest seven transport-verified generations, refuse stale/changed
replays, unknown contents or corrupt previous generations, and never prune
before validating a new generation. An interruption during publication or
pruning can leave an extra verified generation or staging/retired directory;
this deliberately blocks further unattended publication pending review.
No automatic cleanup of unexpected objects, no plaintext staging here.
A receipt must arrive via authenticated SSH; it is not a digital signature
and does not prove plaintext validity or sender freshness. Independently
preserve a successfully decrypted recovery copy before enabling retention.

33 combined synthetic tests passed (including real disposable GPG public
listing, 11 envelope tests, 12 backup tests and 5 transport tests). The
production public key is not enrolled; no transfer, timer or pruning is
enabled. Next steps: owner completes the local key ceremony, operator
verifies the public fingerprint, installs a public-only sender keyring on Pi,
performs a bounded actual encrypted export through authenticated SSH, verifies
recovery with the owner's local key, and only then enables daily scheduling.
Ubuntu is off-Pi storage but not an independent off-site location.

## Public enrollment readiness update

The owner completed the interactive key ceremony after changing only the
recovery-specific pinentry to terminal curses. The primary and encryption
subkey public fingerprints and expiry were independently matched against the
owner-confirmed local enrollment record; no private key was read or exported.
Fingerprints, public certificate files, the real recovery keyring and local
operational paths remain outside Git. Actual public-only enrollment on Pi,
first encrypted transfer, local passphrase-protected restore and daily
scheduling are not yet completed.
