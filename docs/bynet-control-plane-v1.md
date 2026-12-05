# ByNet control plane v1 contract

Status: implementation contract, not evidence of deployment. Owner authorization on 2026-12-03 permits autonomous development with Codex/Astra while preserving the active home VPN trial. Home-France exit only; approximately 20 devices. No domain is required for local development.

## Boundaries

Development lives in this worktree. The original repository and live Pi/router services are not development targets. Never read or copy private profiles, private operator state, credentials or router backups. The current trial retains its existing absolute deadline; its continuation is a separate operator task. Do not start nested Codex instances. No commit/push is needed for implementation; root coordinates Git checkpoints.

## Service and authentication

Python standard library, SQLite private state, authenticated HTTP on loopback only by default. Admin API uses a high-entropy bearer administrator secret provisioned by CLI into an owner-only file; no default password. UI accepts the administrator secret and holds it in memory only. Device API uses independent high-entropy tokens stored as digests. Never log secrets, URLs containing subscription tokens, UUIDs, profile bodies or browsing destinations. No permissive CORS; validate Host and Origin; bound input sizes. Public deployment requires an explicit reviewed TLS proxy/isolation setup and is not enabled by development commands.

## Routes

- GET /health: minimal non-sensitive readiness.
- GET /v1/admin/devices: {devices: [DeviceStatus]}.
- POST /v1/admin/devices: create registered identity with owner_label, label, platform (android/ios), core_version, quota_bytes (null unlimited), validity_seconds (null unlimited), expires_at (UTC ISO string or null). Return device status plus the issued client token. No implicit traffic activation on download.
- GET /v1/admin/devices/{id}: DeviceStatus.
- POST /v1/admin/devices/{id}/disable: stop access and live sessions for this identity.
- POST /v1/admin/devices/{id}/enable: only if current policy permits; revoked identities cannot be re-enabled.
- POST /v1/admin/devices/{id}/revoke: terminal revocation, including cached profiles and open sessions.
- POST /v1/admin/devices/{id}/renew: explicit new policy; preserve counters unless reset_usage is explicitly true. No automatic reset on restart/import.
- GET /v1/admin/devices/{id}/profile: authenticated profile download, only if configured and registered. Response attachment; no secret in list/status.
- POST /v1/admin/devices/{id}/rotate-token: replace client API/subscription token; return new token once; token rotation is distinct from transport revocation.
- GET /v1/client/status: scoped DeviceStatus using client bearer token.
- GET /v1/client/profile: scoped sing-box configuration using client bearer token.
- GET /s/{token}/profile.json: subscription equivalent. Do not log request path. GET /s/{token}/status gives scoped status; invalid tokens use generic errors.

DeviceStatus fields: id, owner_label, label, platform, core_version, status (active/disabled/revoked/expired/exhausted), used_bytes, quota_bytes, remaining_bytes (null unlimited), validity_seconds, activated_at, expires_at, last_seen_at, online, enforcement (available/unavailable/pending), created_at. Dates UTC ISO 8601. Online is an observation with freshness, not merely a running process. Errors: {error: {code, message}}; errors must not contain credentials or implementation tracebacks.

## Policy and enforcement

Unique transport credential per device. Quota sums upload and download. A validity duration starts once on first verified authenticated traffic; an optional absolute expiry is also honored. Deadline/counters survive restart and counter epochs. SQLite updates are transactional. A controller failure must not grant unlimited access. Bound and disclose polling overshoot; never claim exact byte enforcement without data-path enforcement.

The runtime interface must reconcile admitted identities, read authenticated traffic counters and stop only the affected identity's active TCP/UDP sessions. Implement an actual Xray worker adapter with process isolation per device if necessary to guarantee termination without restarting other users. Worker processes/listeners/API ports are separately owned, bounded and do not touch existing systemd services. Public listener defaults must not be enabled. Stop expired/revoked/exhausted workers and prevent restart. Persist accounting across worker epochs; crash recovery must be conservative and explicit. Never mark enforcement available based solely on a database status change. Use maintained VPN engines and the existing profile renderer, not custom cryptography.

## UI and mobile

Private responsive admin UI consumes these routes, no third-party scripts/CDNs. Dedicated app imports a URL/file/QR and uses an embedded maintained VPN engine; status comes from server API. Existing sing-box remains usable for transport tests. The native app must not pretend to connect when only a UI toggle changed. Platform/signing/build limitations remain explicit.

## Acceptance

Meaningful tests for authorization, secret redaction, input validation, persistence, counter epoch handling, first-use activation, expiry/revocation of active sessions, unaffected second device, token rotation, profile rendering and API HTTP behavior. Existing offline tests must remain passing. Actual phone/20-device/call tests require real-world evidence; synthetic tests do not establish those outcomes.

## Confirmed response and UI details

Create/rotate-token responses are {device: DeviceStatus, client_token: string, subscription_url: string|null, status_url: string|null}. URLs stay null unless an explicit public HTTPS base URL is configured; do not imply loopback URLs work from a remote phone. Renew accepts quota_bytes, validity_seconds, expires_at and reset_usage (false by default). Static UI assets are /static/bynet.css and /static/bynet.js, index at /. Admin UI agent owns backend/static/**.

## Independent review requirements

Disable destination logging in the ByNet-returned configuration copy without changing the existing trial renderer globally. Revoke acceptance must keep device A and B TCP/UDP streams open from the same source, stop A, deny cached A credentials, and leave B on its original connection. Workers need independently bounded lifetimes for a dead or SIGSTOP-stalled controller, not only clean-shutdown cleanup. Preserve accounting high-water per worker epoch; counter rollback/unknown epoch must not grant fresh quota. Account for the duration of a complete polling cycle across 20 workers. Server-side routing must deny private/IPv6/home-management destinations including the control plane and Xray stats API; client-only routing is insufficient. Management API routing is restricted to its own inbound tag.

## Current priority: web application first (owner steering, 2026-12-03)

Ship the private administrator dashboard plus a user web portal/PWA at /app/ first. The browser manages subscriptions and displays server status; actual system VPN remains in sing-box for this increment. Native source and an Android development build may be preserved, but native publication/expansion is deferred. Static user assets live in backend/static/client/ and must be served safely under /app/ with correct MIME types; do not cache authenticated APIs, subscription URLs, tokens or profiles in any service worker. /app/ is a UI surface, not a bypass for admin authentication. User has neither a Mac nor an Apple Developer account; iOS build/signing/device validation remains unavailable.

DeviceStatus.expires_at is the effective minimum deadline. Add absolute_expires_at for the originally configured absolute cap. Renew omitted fields preserve policy; validity_seconds remains total validity from the immutable first activation, not an implicit new clock. The UI must explain that behavior and can explicitly replace/remove the absolute cap. A future explicit extension operation must not silently reset first-use activation. Never feed an effective deadline back as an absolute cap by default.

## Runtime correctness gates for local acceptance

A proven scheduled time-expiry stop must be distinguishable from a crash or missing telemetry. Preserve all measured traffic and immutable activation timestamps through renewal. A pre-stop sample is a lower bound, not proof of a complete final count. Seal epochs with a stop reason and explicit accounting uncertainty; expose any unresolved uncertainty to administrator and device status. A time-only policy can be explicitly renewed after its scheduled cutoff without deleting measured history. An uncertain finite byte allowance must not silently gain more access: require a documented explicit reconciliation or new allowance that preserves prior measured totals and audit history. Never use an automatic zero-usage reset to recover an ordinary expiration. Polling still does not establish exact byte billing.

After configuration validation and port probes, re-check current policy, revision and hardened store time in a short serialized section immediately before starting the worker. Revocation or expiry during preflight must not launch an obsolete credential. Test-only loopback echo exceptions must be restricted to the explicit internal lab argument in both routing and the engine's final outbound rules; no production configuration option may enable them.

The local launcher owns no live transport configuration. It binds only loopback, initializes a new private web state once, reuses it on subsequent starts, and reports web readiness separately from device transport admission. The existing home trial stays independent of this development state.

## Final additive status fields and verified local delivery

`DeviceStatus` additionally exposes `reserved_bytes`, `accounting_uncertain`, `time_uncertain` and `last_stop_reason`. `used_bytes` preserves measured traffic for the current usage period; `reserved_bytes` separately holds unknown old finite allowance. `remaining_bytes` is authoritative and accounts for both. Raising a stopped uncertain cap from 1,000 to 1,001 with 15 measured bytes and 985 held grants one new byte, not the unknown old allowance. An explicit usage reset retains its previous measurements in policy_audit and never resets first-use activation. The administrator and user interfaces explain accounting and time uncertainty separately.

Clock wall time, elapsed time and boot identity are persisted in one transaction. Elapsed clocks are compared only within the same boot. A normal reboot with advancing wall time preserves still-valid deadlines and recorded usage; ambiguous time closes time-dependent admission. Nine independent clock regressions cover the final behavior.

The local web launcher is running at loopback port 8787 with newly initialized private web state. It starts no transport runtime and does not enroll any new identity on the live home trial. Full actual HTTP/browser tests and separate synthetic Xray acceptance passed; final observations are in bynet-development.md and bynet-release-checklist.md. Public deployment and physical-phone validation remain separate steps.


## Platform development phase 1 — additive monitoring API

Status responses (admin, client bearer and subscription status) add six fields.
All are computed from the same transactional server observation; no client
timestamp or profile-provided usage is trusted.

| Field | Contract |
|---|---|
| observed_at | UTC time of this server observation |
| validity_state | awaiting_first_use, running, expired, unlimited, unknown |
| validity_elapsed_seconds | Whole seconds of first-use calendar validity elapsed, capped by the duration and effective expiry; null for an absolute-only/unlimited duration or uncertain time |
| validity_remaining_seconds | Whole seconds of available validity, bounded by the effective deadline and any not-yet-started duration; null for unlimited or unknown |
| activity_state | recent_traffic, no_recent_traffic, restricted, unknown |
| tunnel_state | unknown for standard sing-box clients; phone TUN on/off is not observed by this API |

Before first traffic a configured duration reports zero elapsed; an earlier
absolute deadline can reduce the available remaining validity. The effective
deadline is the earlier of absolute expiry and first-use expiry. Calendar
validity continues while idle or disabled; this is not accumulated connected
time. Fractional seconds are rounded down; a remaining value of zero shortly
before the exact deadline does not replace the authoritative policy status.
Time faults yield unknown and null time counters. Policy status, enforcement
and measured activity are distinct. Positive recent traffic requires a fresh
admitted lease and a valid observation within ten seconds. An uncertain
accounting history without recent positive evidence remains unknown. The
existing online compatibility field is not a connected-device count.
A future ByNet app can report actual local tunnel state; such client telemetry
must never override authoritative server accounting or grant access.

### Private administrator activity history

GET /v1/admin/devices/{id}/history requires the administrator bearer token.
Only a registered device's history can be requested. The private server opts
in through serve --history-db <absolute-private-history.sqlite3-path>.
No path autodiscovery, public-server option, writes to the history DB or query
parameters are supported. The public route allowlist remains unchanged.

The response contains state (sampled or no_observations), observed_at_unix
(epoch seconds or null), source_available, device_observation_available,
history_incomplete, truncated, and at most 120 newest-first intervals.
Intervals contain start_unix, end_unix, upload_bytes, download_bytes, evidence
and fixed reasons. Unknown intervals have null byte deltas, never zero-filled
estimates. Clock-discontinuity intervals can contain non-comparable endpoints.
No baseline is not evidence of zero usage. Availability describes the recorded
observation, not a fresh liveness guarantee; display the observation timestamp.
Missing/unsafe/busy/corrupt history returns a redacted 503. Unauthorized and
public requests are rejected before invoking the reader. The response is
no-store and omits raw checkpoints, identifiers, credentials, epoch hashes and
other devices' records. The observer remains an independent writer; API
history readers are serialized within the process to avoid POSIX record-lock
interference. No production service/configuration change is part of phase 1.


## Additive private password session contract

POST /v1/admin/login accepts only {password: string}, without an Authorization
header, subject to the existing origin and private listener gates. It returns
{session_token: string, expires_in: 3600}. Missing password enrollment returns
503 password_setup_required, incorrect input 401, and rate-limited requests
429. POST /v1/admin/logout with a session bearer and {} revokes that session.
The admin routes accept valid sessions as well as the existing technical token.
Session tokens never authenticate to client routes. No public login route,
password reset endpoint, default password, persistent browser session or schema
migration is introduced. Session limits and rate limits are process-local.


### Additive private subscription recovery

GET /v1/admin/devices/<id>/subscription returns the existing envelope
(device, client_token, subscription_url, status_url). The existing admin
bearer/session and origin checks apply; public listener denies the route
before authentication. POST is not allowed. The recovery nonce lives in
the existing meta table; no schema migration or change to client API
authentication occurs. Missing legacy nonce is 409 subscription_legacy;
missing/corrupt root material or hash mismatch is 503
subscription_key_unavailable. Revoked identities are denied. Issuance
and reissuance update the nonce and digest transactionally. Revocation
removes the nonce. An authorized read never changes the issued token or
transport identity. The same private root file is required after restore.
The frontend converts GB/days to exact existing byte/second wire units.
