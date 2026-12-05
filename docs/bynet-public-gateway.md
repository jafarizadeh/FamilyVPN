# ByNet customer HTTPS boundary

## Status and scope

This change prepares a customer HTTPS boundary in source. It does not install
services, change DNS or router/firewall rules, provision live certificates,
expose a device, or modify the existing administration listener.

The gateway uses standard Caddy modules and a separate customer-only backend.
The offline renderer is `scripts/bynet_public_gateway.py`; it returns JSON to
stdout and never opens certificate files, writes configuration, starts a
process, looks up accounts, or contacts a network.

The reviewed Caddy baseline is **2.11.9**, released on 2026-11-05. Use an
operator-verified official release at least this recent, and review subsequent
security updates before deployment. In particular, versions through 2.11.1
contain a `vars_regexp` double-expansion issue; those versions are unsuitable
for this configuration. Sources:
[Caddy 2.11.9 release](https://github.com/caddyserver/caddy/releases/tag/v2.11.9)
and [Caddy advisory GHSA-m2w3-8f23-hxxf](https://github.com/caddyserver/caddy/security/advisories/GHSA-m2w3-8f23-hxxf).

## Listener separation

| Component | Prepared address | Responsibility |
| --- | --- | --- |
| Private administration | Existing IPv4 loopback listener; host bundle uses 8788 | Administration UI and authenticated administrative mutations |
| Customer backend | `127.0.0.1:8789`, explicit `serve-public` command | Exact portal asset and customer route allowlist; no administration |
| Customer HTTPS | Default `127.0.0.1:8443`; explicit RFC1918 bind for later reviewed host staging | Caddy TLS, public Host/Origin checks, route restriction, no-store responses |
| VPN data and runtime | Existing independently controlled listeners | Transport, policy and accounting enforcement; not managed by this renderer |

The private CLI's historical `serve` default remains 8787; this does not change
the host bundle's explicit administration port 8788. Do not point Caddy at
either administration port. The renderer fixes its only upstream to 8789.

A proxy allowlist alone is insufficient: rewriting public Host/Origin to the
loopback values could make a mistakenly widened route reach administration.
`Server(..., public_only=True)` therefore independently rejects administration,
private assets, unknown paths and non-GET methods before authentication or
store operations. Even a valid administrator credential cannot open these
routes. The customer listener's `/` returns 404; Caddy alone provides the safe
public root redirect.

The new command is intentionally separate and has no `--runtime` flag. An
operator deployment plan can use the existing state and runtime configuration:

```sh
python3 /opt/bynet/releases/REVIEWED/scripts/bynet_admin.py \
  --state /var/lib/bynet/state serve-public --port 8789 \
  --config /var/lib/bynet/config/runtime.json
```

This is a deployment prerequisite, not a command executed by the development
change. The runtime controller must already own transport workers. Omitting
settings allows portal/status checks but leaves profile publication unavailable.

## Exact public contract

All public application routes accept **GET only**. POST, HEAD, OPTIONS and
other methods are denied. No CORS permissions are emitted.

| Public target | Behavior |
| --- | --- |
| `/`, `/app` | 308 redirect to the fixed relative destination `/app/` |
| `/app/`, `/app/index.html` | Customer portal shell |
| The explicit portal assets below | Serve the existing bounded backend static asset allowlist |
| `/v1/client/status` | Requires a current device bearer credential |
| `/v1/client/profile` | Requires a current device bearer credential and active policy/live enforcement |
| `/s/<43-character-device-token>/status` | Requires the current credential carried by this exact subscription path |
| `/s/<43-character-device-token>/profile.json` | Requires that credential and active policy/live enforcement |
| `/v1/admin/...`, `/static/...`, `/health`, unknown targets | Denied; never proxied |

Portal filenames are the immutable source tuple:

`index.html`, `portal.css`, `portal.js`, `qr.js`, `zxing.min.js`,
`sw.js`, `manifest.webmanifest`, `icon-192.png`, `icon-512.png`,
and `zxing-license.txt`.

There is no Caddy filesystem server, directory browsing, wildcard asset
exposure, path-prefix stripping or URI rewriting. Backend asset bounds and
symlink refusal still apply. Deploy the reviewed release assets read-only.

Device and administrator credentials have separate lookup domains.
Administrator credentials are rejected on customer API and subscription
routes. Rotation invalidates the old device credential. The public listener
also rejects revoked-device credentials. A valid current credential can still
read disabled, expired or exhausted account status, so the customer can see
the reason and remaining volume. Profile downloads continue to require active
policy and matching live runtime enforcement. Private listener status semantics
remain unchanged.

## Host, origin and raw request targets

Caddy checks the configured canonical DNS authority, including the non-default
external port, and requires TLS SNI to agree with Host. An Origin must be absent
or exactly the configured public HTTPS origin. Empty, null, foreign and duplicate
Origins are rejected. Sec-Fetch-Site must be absent, `same-origin` or `none`.
The only exception is a credential-free landing-page GET with **all** of these
conditions: the original request target is exactly `/`, `/app`, `/app/` or
`/app/index.html`; Sec-Fetch-Site is exactly `cross-site` or `same-site`;
Sec-Fetch-Mode is exactly `navigate`; Sec-Fetch-Dest is exactly `document`;
and both Origin and Authorization are absent. Empty or duplicate fields do not
satisfy the exception. This permits opening a shared portal link as a top-level
document. It does not permit cross-site/same-site asset, API, subscription,
administration, iframe or fetch requests, even with valid credentials.

Caddy ORs multiple entries within a `vars` matcher. The exception therefore
uses separate singleton matchers joined by nested `not`:
`NOT (NOT target OR NOT site OR NOT mode OR NOT destination)`, together with
the header-absence matcher. Only when every condition matches does it remove
Sec-Fetch-Site before the normal Fetch-Site gate and proxy. The route continues
through the existing request-body and exact-path gates; it grants no access
by itself. The Host/TLS, GET and Origin gates precede this exception. No other
request header is changed by the exception. The backend's independent checks
are unchanged, including its rejection of cross-site/same-site Fetch-Site.
Fetch metadata is request context, not authentication; customer credentials and
profile policy/live-enforcement checks remain required on their own routes.

Only after these gates pass does Caddy replace upstream Host with
`127.0.0.1:8789` and Origin with `http://127.0.0.1:8789`. This satisfies the
backend's unchanged loopback Host/Origin checks. Forwarded metadata is removed;
the backend does not trust public forwarding headers or use them for authorization.

The gateway matches `{http.request.orig_uri}`, the original request target,
with exact `vars` comparisons and one fully anchored subscription regexp.
Caddy's ordinary `path` matchers decode and clean paths, so they are not used
for this boundary. Queries, percent escapes, duplicate slashes, dot segments,
backslashes, case variants, absolute-form targets and suffix additions cannot
turn into allowed routes. The backend additionally compares its original
request target with the parsed path to reject Python HTTP-server leading-slash
normalization. The subscription filename uses a literal dot.

For header comparisons, Caddy's header placeholder joins all field values with
commas. Exact comparison of that joined value rejects duplicates; an ordinary
any-value header matcher would be insufficient. Relevant upstream references:
[request matchers](https://caddyserver.com/docs/caddyfile/matchers),
[original URI and header placeholder implementation](https://github.com/caddyserver/caddy/blob/v2.11.9/modules/caddyhttp/replacer.go),
and [reverse proxy headers](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers).

## Offline rendering and TLS

A local-stage rendering uses the example customer hostname and TLS port 8443:

```sh
python3 scripts/bynet_public_gateway.py \
  --public-host vpn.example.com --public-port 8443 \
  --listen-ipv4 127.0.0.1 --listen-port 8443 \
  > caddy-public-staging.json
```

With no certificate paths, Caddy's internal issuer is selected and system trust
installation is explicitly disabled. No public certificate authority is
contacted. Merely rendering this JSON creates no keys or certificates. Starting
or validating it later may create an internal CA in the configured Caddy
storage directory; use the isolated test harness for development validation.

Internal-CA mode is for controlled local TLS staging. It does not establish
browser, iOS or Android trust. A VPN profile's pinned CA does not automatically
make a browser trust the portal. The operator must choose and validate the
portal's certificate chain and hostname separately, without disabling TLS
verification.

The renderer can instead reference an operator-provisioned certificate/key
pair; it validates path syntax but never reads either file. A later plan may
use external HTTPS port 443 forwarded to an unprivileged 8443 listener:

```sh
python3 scripts/bynet_public_gateway.py \
  --public-host vpn.example.com --public-port 443 \
  --listen-ipv4 192.168.10.2 --listen-port 8443 \
  --certificate-file /var/lib/bynet-public/tls/server.crt \
  --key-file /var/lib/bynet-public/tls/server.key \
  > caddy-public-plan.json
```

The RFC1918 address above is illustrative. Rendering does not inspect or apply
it. This mode disables automatic certificate management; renewal is an explicit
operator responsibility. Caddy uses its default TLS versions and cipher suites.
The gateway serves HTTP/1.1 and HTTP/2 over TCP. Explicitly selecting these
protocols prevents Caddy from advertising the private listener port 8443 for
HTTP/3 when the router forwards public TCP 443.
Caddy's administration API and configuration autosave are disabled.

The configured external origin must match the portal URL clients actually use.
For an external 443 plan, set runtime `public_base_url` to
`https://vpn.example.com` after operator review. The current runtime settings
accept the public subscription base on standard HTTPS port 443; the local
8443 stage can exercise portal and bearer API requests independently.
No HTTP port 80 listener or automatic HTTP-to-HTTPS redirect is introduced.

Caddy documentation:
[automatic HTTPS and local trust](https://caddyserver.com/docs/automatic-https),
[PKI trust installation](https://caddyserver.com/docs/modules/pki),
[configuration API options](https://caddyserver.com/docs/json/admin/).

## Credentials, caching and diagnostics

Subscription URLs are bearer credentials. They must not be copied into
issues, general-purpose logs or public examples.

Every application response, including redirects, denied requests, backend
errors and Caddy-handled errors, has `Cache-Control: no-store` and
`Referrer-Policy: no-referrer`. The usual CSP, frame denial and MIME-sniffing
protections are preserved. Error bodies contain fixed text; Caddy error status
codes are retained without reflecting request paths or exception details.

Access logging is not enabled. Both Caddy's structured runtime output and its
Go standard-library logging sink use the discard writer because reverse-proxy
errors can contain credential-bearing request paths. The backend already
suppresses request/error logs. A future observability design must use aggregate
health counters without tokens, URLs, destinations or customer identifiers;
enabling generic request/debug logs would change this boundary.

No-store and no-referrer govern responses, not every possible storage surface:
a user may still place a subscription URL in browser history or a VPN app.
Use the customer portal's bearer workflow where appropriate and rotate a
credential after accidental disclosure. Caddy has no access to the private
state directory or administrator token in the intended deployment.

Reference: [Caddy logging configuration](https://caddyserver.com/docs/json/logging).

## Validation and remaining deployment work

Targeted development checks:

```sh
BYNET_CADDY_BINARY="$PWD/.local/tools/caddy-v2.11.9-amd64/caddy" \
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_bynet_public_gateway.py -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_bynet_public_host.py -v
```

If Caddy is not on PATH, set `BYNET_CADDY_BINARY` to an explicitly reviewed
local executable for the gateway test command. The tests never download or
install a binary. An absent binary produces an explicit skip; a present binary
older than the reviewed baseline fails.

The real-Caddy checks isolate storage and XDG directories under a temporary
repository directory, disable trust installation and use synthetic credentials.
They run `caddy validate`, then an ephemeral IPv4 loopback HTTPS gateway and
customer backend. The test client verifies both the synthetic CA chain and
the hostname. They cover administration denial with a valid administrator
credential, missing/device credentials, exact path/method/Host/Origin checks,
duplicate Origins, unsafe target forms, root redirection, chunked GET denial
before any backend connection, and no-store responses. Navigation regression
cases cover both cross-site and same-site landing pages, excluded routes and raw
target aliases, missing/invalid/duplicate Fetch metadata, present/empty/duplicate
Origin and Authorization, and preservation of Host, method and body gates.
Rejected-navigation cases assert that no backend connection was made.
A synthetic upstream TCP close also exercises a real Caddy transport error:
it must return a fixed 502
body without request-token leakage into captured process output.

For this navigation fix, the supplied local Caddy 2.11.9 binary passed
configuration validation. **15 gateway/CLI/validation tests and 20 public-host
tests passed**, but the gateway command failed overall: the HTTPS test class
could not create its synthetic loopback backend socket in the restricted
development sandbox (`PermissionError: [Errno 1] Operation not permitted`).
The updated real-Caddy navigation tests have therefore **not been wire-verified**
in this environment; configuration validation does not establish matcher runtime
behavior. Rerun the gateway command in an operator-approved local environment
that permits the isolated loopback harness before installing this patch.
These checks use synthetic local inputs, not external-network or phone validation.
The HTTPS wire tests use HTTP/1.1 and check that the redirect omits Alt-Svc.
The suite checks the configured HTTP/2 protocol in JSON.

Before exposure, the operator still needs a reviewed host/service plan,
read-only release ownership, separate Caddy storage permissions, a dedicated
Caddy service identity without private-state access, a trusted portal
certificate and renewal plan, collision checks for 8443/8789, and reviewed DNS,
NAT and firewall settings. Existing admin and management listeners must remain
private. Caddy and backend resource limits mitigate ordinary malformed/slow
requests but do not constitute a denial-of-service guarantee.

External browser and phone tests must then verify the exact public hostname,
certificate trust, portal installation, subscription import/refresh, disabled
and expired account status, credential rotation/revocation, and failure
behavior across the intended network. No such result is claimed here.
