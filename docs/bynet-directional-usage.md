# ByNet directional usage — development acceptance

Owner requirement: show upload, download, measured total, quota, remaining
allowance and measured percentage for each device in both private administrator
and authenticated customer views. Unmetered accounts display measured traffic,
unlimited quota and no fabricated percentage. Decimal MB/GB are used for display.
The server is authoritative; device-local counters are not billing evidence.

## Contract
The schema-1 status adds upload_bytes and download_bytes. They are nonnegative
integers summing to used_bytes when established, or both null when historical
directional data cannot be reconciled. A zero measured total has zero directions.
The existing per-epoch cumulative counters are the source. Explicit future usage
resets save cumulative directional baselines and the corresponding reset audit ID
in the existing meta table inside the same transaction. Old resets without valid
baselines must not be estimated. Existing quota, activation and reset policy are
unchanged. No database schema migration is required. Previously held credit
(reserved_bytes) is not measured traffic; remaining_bytes is server-authoritative.
An uncertain measurement is a minimum, with exact byte counts displayed in that
case. The percentage is measured use / quota, not the withheld share; the user's
quota meter continues to reflect the allowance no longer available.

## Evidence and limits
Synthetic repeated-sample, multi-epoch, multi-device, renewal, explicit reset,
legacy reset, unlimited and uncertain accounting checks passed. Both interfaces
show the same status, and browser fixtures verify missing-direction fallback,
held credit, percentage and language behavior. API authorization boundaries are
unchanged. No live database, legacy pilot, profiles, router or VPN process was
modified. The feature remains a development candidate; release deployment,
actual traffic measurements from physical devices and accounting recovery must
be accepted separately. The legacy pilot did not have Xray per-user traffic
statistics enabled and historical bidirectional totals cannot be reconstructed.
