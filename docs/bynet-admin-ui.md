# ByNet private administrator dashboard

The dashboard ships as three dependency-free files in `backend/static/`. The control-plane HTTP service serves `index.html` at `/`, `bynet.css` at `/static/bynet.css`, and `bynet.js` at `/static/bynet.js`. Serve HTML, CSS and JavaScript with their corresponding MIME types. Use the same origin for assets and the authenticated API. The page needs no external hosts, inline scripts, inline styles, remote fonts or build step.

## Operator workflow

Open the private service URL and enter the administrator key. The Persian right-to-left interface includes an English switch. The directory shows registered devices, access state, observed connectivity and traffic usage. Select **Manage** to inspect quota, remaining bytes, activation, expiry, last observation and enforcement, or to change access. A status marked pending or unavailable reflects the last report from the service.

**Add device** accepts a device name, owner, platform, core version, optional byte allowance, duration after first use in seconds, and an optional absolute expiration. The absolute date field uses the browser’s local time zone and sends UTC to the API. A blank field on registration requests an unlimited allowance or duration, or omits an absolute deadline. Renewal omits unchanged policy fields so an effective deadline derived from first use never becomes a new absolute cap. Select **Set a new deadline** or **Remove absolute deadline** to change the absolute policy explicitly. Renewal preserves recorded usage unless the operator selects and confirms the reset option. Disable, revoke and key rotation have separate confirmation prompts.

Successful registration, explicit link reissuance and administrator recovery open a private handoff dialog. The key and any issued subscription or status URLs start concealed. Use **Reveal** or **Copy** to share a value privately. Closing the dialog discards those values. Clipboard writes require browser support and may need a secure context. A manual selection is available after revealing the field. **Download profile** requests an authenticated attachment and saves it as `bynet-profile.json`. Both profile downloads and clipboard copies require an explicit operator action.

The administrator key stays in page memory. A reload, page exit, sign-out or API 401 clears the session. Polling reads the directory every 30 seconds while the document is visible. Returning to the page refreshes immediately. A failed refresh retains the last successful observation with a warning and timestamp. The interface never automatically repeats a write after losing its response.

When a session ends before all traffic can be measured, the directory and device details label the recorded count as a minimum. Available allowance comes from the server’s remaining-byte field. For example, a device can have at least 15 bytes of confirmed traffic, 985 bytes held against the allowance for unmeasured traffic, and 1 byte available under a 1,001-byte cap. A positive held amount appears separately in the details and renewal form. The details include the last reported stop reason, and the renewal form repeats the uncertainty until the service reports it resolved.

## API integration

The request and status schemas are in `docs/bynet-control-plane-v1.md`. The UI uses the directory response `{devices: [DeviceStatus]}`. Successful create and rotate responses carry `device`, `client_token`, and nullable `subscription_url` and `status_url`. Profile responses must include `Content-Disposition: attachment`. The backend authenticates and authorizes every API operation independently of the visible controls.

With loopback HTTP for local development or a reviewed private HTTPS deployment, return `Cache-Control: no-store` on sensitive responses. A same-origin content security policy can restrict scripts, styles and connections to the service. Exclude credentials, device IDs, subscription paths and profile bodies from logs. The frontend emits no logs.

## Offline verification

Run the following from the development worktree.

```sh
node --check backend/static/bynet.js
python3 -m unittest discover -s tests -p test_bynet_admin_ui.py -v
```

The Python checks verify asset routes, markup IDs, translations and browser storage exclusions. When Chrome or Chromium is installed, an isolated headless browser also exercises the actual page with synthetic responses, including rejected sign-in, device actions, one-time issuance, resets, attachment downloads, stale data and authorization loss. This test opens local files and uses an ephemeral profile. It starts no HTTP listener. Backend authorization, enforcement, real-client connections and operator deployment require their own verification.


## Platform phase 2 — graphical account detail

The directory lists every registered device/account, including revoked records,
with the existing search and status filter. The whole visible row opens the
same graphical detail dialog as its keyboard-accessible Manage button.
The dialog includes four consumption cards, a quota progress bar based on
server-reported remaining allowance (not just measured bytes), a directional
upload/download split, and a server-derived calendar validity meter. Unknown,
unlimited, incomplete and held-allowance values remain distinct. The exact
phone tunnel state is unknown in the temporary sing-box workflow.

The detail view reads the new private history API for the selected account.
Its latest 24 intervals use stacked upload/download bars and a distinct unknown
marker; equal bar widths do not represent time duration. A collapsible table
contains all returned intervals (up to 120). Read errors preserve a visibly
stale previous observation, and no baseline is different from zero traffic.
The history response is bounded and validated in the browser. Account switches,
modal dismissal and sign-out discard history and prevent delayed responses
from being displayed in another account. The selected history is refreshed with
the existing visible-page 30-second directory polling; manual refresh remains.
All graphics are local SVG, native progress/meter elements or canvas, without
external chart services or inline script/style requirements.

The private credential dialog can explicitly reveal a QR encoding the official
Sing-Box remote-profile import URI for the valid HTTPS subscription URL, and
save it as a PNG. It also exposes a separately concealed native import link.
The same QR is accepted by the ByNet portal; the raw HTTPS link is preserved. It reuses
the locally shipped ZXing library; a real browser encode/decode round trip
was tested. The QR is bearer-equivalent and never automatically revealed,
transmitted to a third party or kept after the dialog is cleared. A file/link
remains available if QR generation fails. Actual phone scanning/import is
not yet validated.

The same complete synthetic browser workflow is exercised in desktop and
narrow viewport sizes, including row selection, account isolation, stale and
invalid history, uncertain quota, expiry, QR roundtrip, actions and sign-out.
Phase 2 is a development change, not a production deployment. The admin
interface remains private and the public customer API allowlist is unchanged.


## Administrator password sign-in

The development dashboard now uses a personal password instead of manually
pasting the technical administrator token. Only the private API accepts
POST /v1/admin/login and POST /v1/admin/logout. Password enrollment/reset is
an owner-only interactive CLI operation, with fixed bounded scrypt parameters
and a random salt in the private SQLite metadata. The login endpoint permits
five attempts in a rolling 60-second window per listener and serializes
expensive verification. Session tokens are random, held as digests in a
bounded in-memory server table, expire absolutely after one hour, and are
invalidated by password change or API restart. No password or session is
written to browser persistent storage. The existing administrator token is
retained for technical clients and recovery. Public routes remain unchanged.
The local preview runs only on loopback; a remote administrative deployment
must retain private access and a protected transport. Password setup on the
production server has not been performed.


The private subscription handoff also offers a `bynet-subscription.json`
portable account file (format `bynet-subscription-v1`). Import this in the
ByNet portal to obtain monitoring authorization. It is separate from the
native sing-box JSON attachment and contains a private subscription URL.


## Administrator subscription retrieval and human-readable units

The add/renew forms use decimal GB (1 GB = 1,000,000,000 bytes) and days
(1 day = 86,400 seconds), including Persian and Arabic numerals. Decimal
GB values convert with exact integer arithmetic; fractional days round to
the nearest second. Existing values round-trip without writing unchanged
wire fields. A blank field denotes unlimited; the optional absolute
deadline remains independent. No server quota/time unit or policy changes.

The account detail opens with prominent Link, QR and subscription file
and Download profile actions, before the traffic charts. Authorized GET
/v1/admin/devices/<id>/subscription returns the same private envelope
for an eligible previously recoverable subscription. No new transport ID,
quota, activation time, counter reset, or credential rotation is performed.
The response is no-store and the credential view stays concealed by default.
Closing the view discards the browser copy. No public retrieval endpoint
exists.

Old accounts contain only an irreversible hash. The existing link stays
valid, but cannot be reconstructed if it was lost. For such an account,
the recovery endpoint returns 409 subscription_legacy. An administrator
may explicitly reissue the link once; this changes only its API token, not
the existing VPN transport identity, usage, allowance, or activation time.
The old URL becomes invalid, so replace it in every remote-profile refresh
client. Future recovery returns the newly issued URL. Revoked accounts
cannot be recovered or reissued.

The recovery PRF uses a domain-separated key derived from the existing
random technical administrator file (admin.token, private 0600), account ID
and fresh random issuance nonce. SQLite still stores only the token digest
and nonsecret nonce, not a plaintext bearer. The private file must match
the existing admin hash. Retain the original file securely for restoration;
a SQLite-only backup is not a full recovery of link material. Changing
the personal administrator password does not change it. Future technical
admin-key rotation requires a separate coordinated key/recovery migration.
The operational public API already masks admin.token and must retain that
restriction. All public routes authenticate against digests only.

Development and synthetic regression only; do not silently migrate a live
legacy account or replace an existing operational subscription URL.

## Simplified profile delivery

The handoff dialog presents only the native profile JSON download, concealed
HTTPS Remote Profile URL, and a single QR containing the official Sing-Box
import URI for that URL. The separate raw token, status URL, native import-link
field and portable subscription-wrapper download are no longer displayed.
A local preview without a configured HTTPS subscription origin can offer
only the configuration download. It must not invent a public link or QR.
Previously issued links and the authenticated recovery API remain unchanged.

## Persian webfont and compact usage display

Vazirmatn is self-hosted as OFL-licensed WOFF2 at three weights. The mobile layout uses compact decimal traffic units while preserving recorded minima and exact-byte details. See bynet-typography-acceptance-20261204.md for the deployment receipt, validation and remaining physical-phone checks.

## Managed endpoint A/B trial

The administrator can create a direct-IP trial or switch an existing account's delivery mode without changing its transport, allowance or validity. The mode is stored in compatible metadata. Default accounts continue to receive the previous profile. See bynet-managed-endpoint-mode-20261204.md for the exact contract, test evidence, activation and remaining foreign-network checks.
