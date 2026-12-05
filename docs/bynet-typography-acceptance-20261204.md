# ByNet typography and mobile layout — 2026-12-04

Status: activated on the private and public delivery services, 17:33 CET.
Owner requested improved Persian font rendering and compact traffic values
after viewing the iOS portal. The old interface relied on platform fonts and
rendered uncertain-account byte counts as oversized, unscaled values.

## Implementation

- Self-hosted Vazirmatn 33.003 regular, semibold and bold WOFF2 assets, derived
  from the installed Ubuntu fonts-vazirmatn package using FontTools.
  The original SIL OFL 1.1 copyright/license is retained alongside them.
  No CDN, third-party runtime font request, or user-supplied font is needed.
- Shared typography in the private dashboard and customer portal, responsive
  font sizes, Arabic-friendly letter spacing, fixed number/unit direction,
  quieter card background and smaller separate minimum-value markers.
  User zoom remains permitted.
- Portal primary traffic values use decimal B/kB/MB/GB/TB/PB/EB and two
  fractional digits at most. A measured lower bound is floored, not rounded
  upward; exact recorded byte counts remain in the expandable details and
  title text. Admin summary/directory lower bounds are also compact while
  detailed uncertain counts remain exact. Accounting uncertainty, reserved
  quota, time validity and server-authoritative balance remain independent.
  An unsafe integer that cannot be represented exactly is not silently
  presented as an exact byte count.
- Service worker shell cache version 8 contains the local fonts and license.
  The font paths are exact allowlist entries in both HTTP and Caddy; no
  wildcard or arbitrary public file access, and no CSP relaxation.
  Existing cached tabs may need a refresh or fresh private tab.

## Validation and deployment

- Full regression: 810 tests run, 801 passed, 9 skipped, no failures or
  ResourceWarning. Separate actual Caddy gateway tests: 25 passed.
- Browser tests exercised the actual bundled font at all three weights,
  Persian and English, measured lower-bound truncation and exact bytes,
  account clearing, and layout at actual 320, 390 and 1280 px viewports.
  The overflow caused by the old decorative gradient was corrected.
  Native iOS/WebKit visual verification remains pending.
- Both immutable role releases have 38 verified files; their respective
  HTTP changes consist solely of four explicit licensed asset entries.
  Actual Pi synthetic HTTP checks and both CLI dry runs passed.
- Fresh root-private database backup and scratch restore passed.
  The Caddy configuration was validated as the gateway service user;
  its only semantic change is the four new explicit font/license paths.
- Private API:
  20261204-admin3-portalroute1-sharedqr1-formats1-endpoint1-typography1.
  Public API:
  20261204-platform2-portalroute1-sharedqr1-formats1-endpoint1-typography1.
  Both APIs and the public gateway were restarted.
- The protected runtime, ingress, legacy and firewall invocation records
  were unchanged. Two nonrevoked accounts and two open epochs were preserved,
  usage remained monotonic, accounting fault counts were unchanged.
- HTTPS from the management LAN returned the complete CSS, JS, shell v8,
  three WOFF2 font files with font/woff2 MIME, license, and QR assets.
  Their bytes matched the reviewed source. Private dashboard CSS and JS
  also matched. Unknown font and public administrative paths remain denied;
  anonymous subscription endpoints remain authenticated. No failed units.
  This was not an independent mobile-network test.

Rollback receipt:
/var/backups/bynet-typography1-activation-20261204-kQFByMEK/.
Inspect and restore the preserved gateway config with the receipt helper,
remove only the two 99-formats3-typography1-release.conf drop-ins,
reload systemd, restart the APIs and start the gateway. Do not restore an
older accounting database or restart the protected runtime/ingress.
No profile or credential was rotated. No commit/push performed.
