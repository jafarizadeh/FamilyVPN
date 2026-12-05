# Administrator usability and subscription recovery — development candidate

Owner observed the operational ByNet test account detail, requested repeated
access to link/QR and GB/day entry. Implemented private explicit recovery,
prominent account actions, exact decimal input, and clearer allowance meter
wording. See bynet-admin-ui.md for the recovery-key and legacy boundaries.

Validation: 803 offline tests, 794 passed, 9 skipped, zero failures or
ResourceWarning. Focused state (34), HTTP (51), browser UI (3) passed.
Synthetic coverage includes restart-safe recovery, corruption/missing
private root, live epoch preservation under explicit token reissuance,
legacy behavior, revocation, unauthorized/public routes, no plaintext
token in SQLite, exact large GB input, localized digits and fractional days.
No operational account, password, URL, quota, runtime or firewall changed
during development. Public API credential-root mask must remain.

## Private API activation — 2026-12-04 16:16 CET

The owner identified the outdated form in the operational dashboard. The
private API now selects immutable 20261204-admin3. Exactly three executable
files differ from platform2 (state.py, http.py, bynet.js). Public API,
gateway, runtime, ingress, legacy VPN, and firewall invocation records
were unchanged. Before activation there were zero nonrevoked accounts
and open epochs. No token was issued or rotated by the deployment.

All 130 focused synthetic Pi tests passed. The 34 installed source assets
matched their package digests. Dry-run and unit verification passed.
Fresh root-private backup generation was verified and scratch restore
passed. Through the actual desktop SSH forward on port 8788, the served
JavaScript exactly matched the corrected source, including GB/day fields
and subscription retrieval. Unauthenticated private retrieval returned
401; the public gateway returned 404 for the same route. Public HTTPS
health checks passed. Authenticated owner interaction with the new
operational UI remains to be verified; no credential was read by the
deployment process.

Rollback receipt: /var/backups/bynet-admin3-activation-20261204-kMr5LVgd/.
If necessary, inspect and remove only the private API drop-in
95-admin3-release.conf, reload systemd, restart only the private API,
and verify protected services. Keep the existing accounting database;
do not restore stale quota data. Do not automatically rotate legacy
hash-only tokens. Personal administrator password enrollment is unchanged.
The private API restart invalidates its in-memory login sessions.
