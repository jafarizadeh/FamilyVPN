# ByNet infrastructure hardening handoff

[Persian companion](bynet-infrastructure-hardening-20261206-fa.md) · [Operation evidence](evidence/hardening-20261206/README.md)

**6 December 2026.** The operator authorized Astra to address infrastructure reliability and security while preserving issued profiles and live sessions. Service interruption was outside that authorization. The standalone monitor update is active. The admission fix is a staged release candidate. Dashboard development belongs to the next phase. The isolated development baseline includes an earlier snapshot of dashboard assets solely as a checkpoint.

| State | Outcome |
| --- | --- |
| Applied | The installed monitor checks the backup timer and the age of the last successful backup command. A one-shot run exercised the updated monitor. |
| Verified | The latest local backup passed a two-database scratch restore. The first encrypted off-Pi copy has a verified ciphertext receipt. Certificate metadata and three DHCP reservations were checked. |
| Staged | The admission patch passed offline tests against both the development snapshot and the installed runtime source. An inactive release contains the candidate. |
| Open | Runtime activation and an external WAN test remain open. The operator deferred decryption and restore of the off-Pi copy. |

## Applied — backup monitoring

The monitor now checks that `bynet-backup.timer` is loaded and active. Separately, it reads the backup service's exit result and monotonic exit timestamp from systemd. Success within 36 hours counts as recent. An older success or a failed command is critical. Missing completion history raises a warning during the first 36 hours of boot uptime and becomes critical thereafter. This gives a freshly booted system time to establish a record. The monitor needs no access to the payload or database to make this check. [Monitor behavior](bynet-domain-monitor.md) · [Implementation](../scripts/bynet_domain_monitor.py)

The installed monitor was replaced atomically. The previous script was verified before replacement, and its retained rollback copy is root-owned with mode `0600`.

| Item | Location or SHA-256 |
| --- | --- |
| Active monitor | `/opt/bynet-domain-monitor/local-v2/bynet_domain_monitor.py` |
| Active digest | `bd6ea0bd984e049b97dc2c07cc7da9ceb49779eafdea084c21173f385f3d9191` |
| Retained previous script | `/opt/bynet-domain-monitor/local-v2/hardening-backup-20261206/bynet_domain_monitor.py` |
| Previous digest | `f01c801d423f06f5c3451d79a43a9423c1cb29be7b066daa043300a89c34aa73` |

The updated one-shot monitor returned an accepted exit status. Backup, DNS, local TLS and service checks were healthy. The overall result was a warning because an external WAN test was not performed. Across the change, all six main services retained the same PIDs, start times and restart counters. The observed local result covers the checks that ran. Internet-side client reachability remains unverified.

**Monitor rollback.** Verify that the active script and root-only previous copy match their respective digests above. If either differs, stop and identify the installed generation before replacing anything. Record the active script's owner, group and mode. Copy the verified previous script into a new temporary file in the active script's directory, apply the recorded installation metadata and verify the temporary file against the previous digest. Flush the file, atomically rename it over the active script, and flush the parent directory. Verify the resulting file's digest and metadata. Run the standalone monitor once and review its result. The application services need no restart for this rollback.

## Verified — local recovery and network dependencies

The latest backup passed manifest and SQLite checks. Both databases were restored into scratch space, the restore succeeded, and the scratch data was cleaned up. The exercise used backup artifacts and did not open a live database or restore over production. It establishes local recoverability for the backup examined. Off-device delivery has separate evidence requirements. [Backup and restore procedure](bynet-backup.md)

The runtime and gateway full-chain files had identical public certificate metadata. The certificate expires at **2027-03-03 16:52 UTC**, about 87.7 days after inspection. There was no pending certificate activation. The check did not initiate a connection through an individual worker, which would have exercised admission. The certificate actually presented by an individual worker was therefore unverified.

All three expected DHCP reservations were confirmed. The operator accepted the current ISP address. This work introduced no change to addressing, public endpoints or routing architecture. [Redacted DHCP observation](evidence/hardening-20261206/dhcp-observation.json)

## Staged — admission recovery and truthful availability

The isolated worktree starts from development-source checkpoint `63c677c58cc8f97626dabdf7e20ced7e95329409`, based on main commit `09bd2e197a60fa555084ce95c894be8766223f2e`. It captures the current development sources used for this work while preserving the original working trees. Runtime behavior changes are confined to the admission listener and the runtime controller. [Listener](../backend/bynet/admission.py) · [Controller](../backend/bynet/runtime.py)

Previously, a temporary error from the listener's `accept()` call could terminate the admission thread while the controller continued to advertise availability. The patch retries recognized transient errors on the same verified listener after an interruptible 250 ms wait. The controller checks listener health before starting a new worker or acknowledging availability. During an observed gate outage it withdraws that acknowledgement, continues accounting for established sessions and renews workers subject to the existing policy, quota and expiry checks.

A terminal listener failure closes the listening descriptor. New admissions then remain unavailable, and recovery requires planned maintenance. The controller keeps processing established workers. The tests cover repeated descriptor pressure, recovery, shutdown during a retry, terminal descriptor cleanup, and continued accounting and revocation across a gate outage. [Admission tests](../tests/test_bynet_admission.py) · [Runtime tests](../tests/test_bynet_runtime.py)

| Validation | Recorded result |
| --- | --- |
| Focused suites on the development snapshot | 36 tests passed |
| Full suite | 836 tests run, overall OK, with 9 skipped. Skips comprised 2 Caddy tests and 7 opt-in Xray tests. |
| Focused suites on exact installed `20261204-recovery2b` source plus only the two patched runtime files | 36 tests passed |
| Target Python 3.13 syntax check | Passed |

The inactive candidate at `/opt/bynet/releases/20261206-admission-hardening1` contains 18 source files and a manifest. No service unit or release link was switched. Restarting the runtime affects its workers and can affect quota accounting, so this candidate was not activated under the no-interruption requirement. An unused candidate requires no runtime rollback.

## Applied — first encrypted off-Pi copy

Automatic review initially held the transfer. The operator then explicitly approved copying the encrypted backup from the Pi to the existing Ubuntu backup destination. The reviewed operation completed. The recipient in the owner record matched the canonical public export, and the Pi used a fresh public-key-only keyring. The private key stayed in place.

The two backup databases and their manifest were encrypted. The destination receipt verified the sizes and SHA-256 digests of all three ciphertext files. Publication was atomic, file and directory writes were flushed, and no generations were pruned. The copy required no changes to live data or profiles and no network or application service interruption. [Backup envelope implementation](../scripts/bynet_backup_envelope.py)

The Ubuntu copy provides an off-device backup at the same site. The receipt verifies ciphertext transport. Automatic review held a proposed decryption and restore check before execution. The operator then explicitly chose to retain the encrypted copy and defer that check. No recovery key was used and no decryption was attempted. The successful two-database scratch restore on the Pi remains a separate result for the source backup. The approved transfer is complete. Scheduled exports and automated retention were not configured.

## Open — dashboard handoff

The tracked ignore file and shared repository-local exclude now omit the private-profiles directory. The previous ignore configuration was backed up outside tracked source. The original working trees retain their pre-existing tracked changes.

Dashboard work can use the development checkpoint as its starting point. Preserve each issued transport UUID, port assignment, TLS identity and profile schema. Keep existing quota settings, accounting counters and epoch history intact. The UI should continue to show unavailable enforcement when the controller withdraws its acknowledgement and distinguish the locally verified checks from external WAN reachability. This infrastructure change introduced no dashboard edits.
