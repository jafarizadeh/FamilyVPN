# ByNet user portal

The user portal lives at `/app/`. It opens in Persian, switches to English, and includes a Home Screen manifest for Android and iPhone. A first online visit installs the public application shell if the browser supports service workers. With the local control plane running, open `http://127.0.0.1:<port>/app/` on the Ubuntu computer and paste the device token from the admin interface. Account status works without a domain or a configured VPN transport. A profile download requires the configured worker to be ready. Loopback refers to the device opening the link. A phone needs a reachable, trusted service address for subscription refresh, or an explicitly transferred standalone profile for a transport test.

1. Paste the device's HTTPS subscription link, its 43-character device token, or the official Sing-Box remote-profile import URI. The portal also accepts an on-device QR scan, a PNG/JPEG QR image, or a sing-box mobile JSON file up to 256 KiB. Camera capture starts after a user action and stops on dismissal or backgrounding. QR images are decoded locally. A loopback HTTP subscription is accepted only at the same loopback origin for development.
2. The account card reads the scoped `GET /v1/client/status` using the device bearer token. It displays the server's status, usage, quota, remaining bytes, expiry and the local time of the last successful check. An unlimited quota and validity waiting for first traffic have distinct labels. A network failure marks a retained in-memory reading as last available. An authorization failure clears the previous reading. When the server flags incomplete accounting, the card labels the measured total as recorded usage and explains that actual usage may be higher. A finite balance uses the server’s reported available allowance. Its bar uses `remaining_bytes` and `quota_bytes` so reserved capacity is reflected even when it exceeds measured usage. An unlimited account has no quota bar. If the server flags uncertain time validity, the expiry field shows a dash and a separate notice asks for administrator review until the server clears the flag. A standalone file has no linked account.
3. **Open in sing-box** invokes its documented remote-profile import scheme. Complete the import and operate the VPN in the native client. **Download JSON** reads `GET /v1/client/profile` or exports the selected standalone file. A file can be imported from the profiles screen in sing-box. A completed handoff or download does not establish a system tunnel. The portal cannot observe the phone's VPN status.
4. **Clear session**, closing or navigating away clears the in-memory subscription and status. Reopen or reload to begin a new session. A deliberate download is a sensitive file saved by the browser. The portal does not save account secrets locally. The app shell caches only the exact, query-free static asset list in `sw.js`. API requests and authenticated requests bypass that cache, disable HTTP caching, reject redirects, omit cookies, and never put the bearer token in the request URL. Logs contain fixed event categories and local times.

A subscription for another HTTPS origin can be handed to sing-box. To see its account, open the portal on its own origin. Tokens are never sent across origins. The production portal needs the project's reviewed HTTPS deployment. A new hostname, account, active trial change or public deployment is outside this increment.

The locally shipped scanner is the upstream UMD file from `@zxing/library` 0.23.0, used through its QRCodeReader, HybridBinarizer and RGBLuminanceSource APIs. The npm tarball SHA-512 is `6fkkoFwP8CHxl6ugnPsj74PLJgX2iRv5zczGAyt5OBzQgxFhuhF0NCEc4t4OvSr8xAv2MRLlI0Iu9ZGDZQ2urA==`. Its Apache-2.0 license is shipped at `/app/zxing-license.txt`. No runtime CDN, external QR service or browser account is used. See [sing-box graphical client profile import](https://sing-box.sagernet.org/clients/general/) and [ZXing JS source](https://github.com/zxing-js/library).

## Verification

Run `python3 -m unittest discover -s tests -p test_bynet_mobile_web.py -v`. The suite checks the static cache boundary and exercises the real UI against a synthetic loopback API in an isolated Chromium profile. Additional desktop Chrome checks passed for actual QR image decoding, decoding a synthetic camera stream, stopping camera capture, denied-camera fallback, offline reload, and the absence of tokens in the shell cache. A further Chrome run used the actual HTTP handler and a newly initialized synthetic SQLite store on a random loopback port. The portal displayed the scoped 10 MB allowance and first-use validity, reported an unavailable profile service when no transport was configured, and reopened the shell offline without account details. Physical phone camera, Home Screen installation and native sing-box handoff still need device tests.


## Platform phase 3 — graphical monitoring and subscription transfer

The development portal now includes directional usage graphics, authoritative
server-reported balance, calendar validity elapsed/remaining, a validity
meter, the server observation timestamp, service readiness, and subscription
traffic activity. Status is automatically fetched every 30 seconds after the
previous request completes, only for a same-origin linked account while the
page is visible and online. There is no overlapping polling. Clearing the
session, going offline, hiding the page or an authorization/policy denial
stops automatic polling; returning to the visible page refreshes status.
A reading older than 45 seconds or invalidated by a visibility/network event
is not current. The portal does not infer a phone's tunnel on/off state.

The portal accepts three monitoring-credential formats: the existing
subscription URL or token, a QR containing the official Sing-Box import URI for that URL (legacy HTTPS QR codes remain accepted by the portal), and a portable file
`bynet-subscription.json` with exactly `format: bynet-subscription-v1` and
`subscription_url`. The file is not a sing-box configuration. Import it into
ByNet to link the account, then use the existing native handoff or download
the proper sing-box JSON. Existing standalone mobile JSON imports remain
available but do not prove account ownership or identify a monitoring token.
The administrator private issuance/recovery dialog exports the same portable file.
No credentials are embedded in arbitrary engine configuration fields.

Sharing is explicit, available only after a recent verified active same-origin
account observation with known time status. Consent is required before the
concealed subscription URL can be revealed/copied, wrapped in the native Sing-Box import URI and encoded as a local QR,
saved as a PNG or exported in the portable file. Device-native sharing is
optional and HTTPS-only. Loopback preview transfer has a visible warning;
it cannot be used on another physical device to reach the original computer.
Closing the dialog, clearing the account, losing valid status or hiding the
page clears the exposed input and QR canvas. The link/file/QR is a
bearer-equivalent credential and should be shared privately. No third-party
QR service, credential persistence or new public API route is added.

### Shared allowance semantics and final native app

Current MVP: all copies of the same admitted subscription use the same
transport identity and server-side accounting record. That is one shared
allowance and validity clock, not one allowance per copy. The portal does not
issue new identities or increase limits on transfer. This is the intended
accounting semantics; actual simultaneous two-phone authenticated traffic,
quota cutoff for both, and cross-platform behavior remain unverified. Profile
rendering is currently platform-specific; sharing is intended for compatible
same-platform clients. Revoke/disable affects the entire profile; a copied
transport credential cannot be independently revoked on one phone. Rotating
only the API token is not transport revocation. Do not equate copies or portal
sessions with a count of physical devices.

Final native design: keep the current stable server-side account/subscription
interface and maintained sing-box engine as separate concerns. Introduce a
parent subscription with independently enrolled/revocable child device
credentials, platform-specific configurations, optional allowed device count,
and atomic shared quota/time aggregation before advertising per-device
control. Native heartbeat may add local tunnel observations but must not
replace server accounting or authorize traffic. Review GPL-3.0-or-later
obligations and Android/iOS distribution/signing before releasing an app.
No native engine integration or schema migration is performed in this phase.

Browser tests cover visual status, validity and direction graphics, actual
QR encode/decode, exported-file import, warning/consent, session clearing,
origin boundary, polling lifecycle, and existing sing-box handoff. The
service worker shell version was advanced; authenticated data remains excluded.

## Shared native import QR

New QR codes carry `sing-box://import-remote-profile?url=<percent-encoded HTTPS subscription URL>#ByNet`, the official graphical client's remote-profile import format. The same code can be scanned in the portal's camera or saved-image scanner. The portal unwraps exactly one import URI, validates the inner subscription URL with the existing validator, and retains its same-origin authenticated request boundary. It never navigates to a scanned URI. Old plain HTTPS QR codes, raw subscription links, tokens and portable subscription files continue to work in the portal. The portable JSON format remains unchanged. A remote profile still requires online access to fetch the current configuration; the QR does not embed an offline configuration. The native app must confirm import. Loopback-only test codes are not reachable from a phone.

The QR and both link forms are bearer credentials. Generate and share privately. The app shell cache version is incremented so the compatible scanner/parser is delivered. Browser tests cover generated PNG reimport, legacy import, URI paste, account/status retrieval, malformed/duplicate/nested/non-HTTP URL rejection, cross-origin restrictions and session clearing. Real iOS/Android camera and native remote-profile download still require owner acceptance.

## Three native profile delivery formats

The administrator handoff and user sharing dialog now expose exactly one
complete native JSON profile file (bynet-profile.json), one HTTPS Remote
Profile URL and one locally generated Sing-Box import QR (bynet-profile.png).
All refer to the same registered account and transport identity. The QR wraps
the displayed HTTPS URL in the official import URI, not an additional account
or alternate profile. The three API delivery routes use the same renderer;
a synthetic integration test verifies identical response bytes.

Raw device tokens, status-only URLs, separate native import-link fields and
portable ByNet wrapper-file generation are removed from the handoff interface.
Legacy wrapper files, plain HTTPS QR codes and native import links remain
accepted by the portal. The complete raw native JSON file is directly
importable into Sing-Box, but contains no monitoring bearer credential:
use the profile URL or QR in the portal to view account status. The file is
a snapshot, while URL/QR obtain the current configuration when fetched.
The user sharing download uses the authenticated same-origin profile route
and suppresses a late download after sharing is closed or cleared.
All three formats are private access credentials. No change to transport
identity, allowance, API authorization, firewall or router policy is needed.

## Persian webfont and compact usage display

Vazirmatn is self-hosted as OFL-licensed WOFF2 at three weights. The mobile layout uses compact decimal traffic units while preserving recorded minima and exact-byte details. See bynet-typography-acceptance-20261204.md for the deployment receipt, validation and remaining physical-phone checks.
