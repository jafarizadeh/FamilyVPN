# ByNet certificate operations: offline preparation

This stage renders an operator-reviewable Certbot + `certbot-dns-ovh` bundle and
adds system-trust TLS preflight to the runtime. It does not contact an ACME server,
change DNS, obtain credentials, issue/renew a certificate, install/start a timer,
or deploy anything. The root operator owns all host inspection and live actions.
Keep the existing private-CA trial and its certificate/key files intact.

## Render a bundle

The JSON plan accepts exactly `zone`, `dns_names`, and optionally `certbot_binary`.
The example below is synthetic; `.test` names cannot obtain public certificates.
Use operator-selected real names only in an owner-private local plan, never in
tracked files or chat.

```json
{
  "zone": "example.test",
  "dns_names": ["vpn.example.test", "portal.example.test"],
  "certbot_binary": "/usr/bin/certbot"
}
```

Names must be lowercase ASCII DNS names without wildcards, trailing dots,
underscores, whitespace, or shell/systemd metacharacters. The zone must have at
least two labels, and its final label must contain letters only. One to four
unique names are allowed, each equal to the zone or below it at a label boundary.
This is syntax validation, not proof of domain ownership, public suffix validity,
provider support, DNS delegation, or ACME eligibility.

The optional executable location is limited to `/usr/bin/certbot` (default),
`/opt/certbot/bin/certbot`, or the isolated versioned installation
`/opt/bynet-acme/releases/5.10.0/venv/bin/certbot`. No executable or installation
is inspected by the renderer. The root operator must use maintained Certbot and `certbot-dns-ovh`
in the same installation. Arbitrary paths, extra plan keys and all secret inputs
are rejected. ACME state paths are fixed under `/var/lib/bynet-acme`.

### Install the isolated Certbot 5.10.0 client

For a fresh installation or rebuild, use the reviewed root-owned virtual
environment and run the following from the release checkout. The requirements
pin Certbot and its OVH plugin to 5.10.0 and Lexicon to the exact 3.25.2 wheel.
Use the same file when refreshing packages in this environment.

```sh
/opt/bynet-acme/releases/5.10.0/venv/bin/python -m pip install -r requirements-bynet-acme.txt
/opt/bynet-acme/releases/5.10.0/venv/bin/python -m pip check
```

Lexicon 3.25.2 first lists `GET /domain/zone/`. A missing child zone lets Certbot
try its parent before querying that zone's status. Lexicon 3.26.0 instead
queries the child zone's status first. With the five single-zone permissions
below, OVH returns 403 for that child, and Certbot 5.10.0 stops discovery.
Certbot sets its own delegated zone for each candidate. Keep the existing five
permissions when issuing or renewing a certificate for a subdomain.
[Lexicon release notes](https://dns-lexicon.github.io/dns-lexicon/changelog.html)
and [Certbot zone discovery](https://eff-certbot.readthedocs.io/en/stable/_modules/certbot/plugins/dns_common_lexicon.html).

The requirements file links to the official 3.25.2 Python wheel and gives pip
its published SHA-256, `0592a30d8d721226668b34b736d7af1332d5c5fccf138626964d644c2b17b9be`.
PyPI provides no build attestation for this wheel. Revisit the pin when a
maintained plugin/provider combination passes staging issuance for a subdomain,
challenge TXT cleanup with unrelated values preserved, and a staging renewal
under the same zone-scoped credential.
[PyPI release files](https://pypi.org/project/dns-lexicon/3.25.2/#files).

### Render the private artifacts

Prepare an owner-private staging directory and mode `0600` plan locally. These
commands show synthetic paths only; the staging parent must already exist:

```sh
python3 scripts/bynet_certificate_bundle.py --plan /tmp/bynet-cert-review/plan.json --dry-run
python3 scripts/bynet_certificate_bundle.py --plan /tmp/bynet-cert-review/plan.json --output /tmp/bynet-cert-review/bundle
```

The plan must be a regular, single-link file owned by the invoking user, mode
`0600` or `0400`, at most 4096 bytes. Input/output paths must be canonical absolute
paths in a private staging tree under `/home`, `/root`, `/tmp`, or `/var/tmp`,
with safe path components. The immediate parent must be owned by the invoking
user with mode `0700`. Symlinks and untrusted writable ancestors are refused;
root-owned sticky temporary ancestors are permitted. These checks do not read
deployment state or credentials.

`--dry-run` prints only validated DNS names, artifact names, and planned paths;
it creates no directory or files. Normal rendering creates a **new**, empty
owner-private directory with mode `0700`, containing mode `0600` artifacts. Any
existing destination, including an empty directory or symlink, is refused.
Rendering is deterministic for the same normalized plan. A failed write can
leave an incomplete private directory for review; it is never reused or
overwritten automatically. Filenames, plans and error messages contain no
credential contents; validated names are intentionally visible in the summary.

The bundle contains:

| Artifact | Purpose |
| --- | --- |
| `ovh.ini.template` | Four-field credential template; placeholders only |
| `ovh-api-scopes.txt` | Exact zone-scoped API access for operator review |
| `certbot-staging.ini` | Dedicated staging ACME server, config, work and logs |
| `certbot-production.ini` | Separate production ACME server, config, work and logs |
| `operator-steps.txt` | Concrete directory preparation, issuance and renewal-test commands |
| `bynet-acme-renew.service` | Root renewal service for only the ByNet production lineage |
| `bynet-acme-renew.timer` | Twice-daily schedule with randomized delay; not installed or started |

## Credentials and DNS-01

The supplied provider contract follows the standard
[certbot-dns-ovh documentation](https://certbot-dns-ovh.readthedocs.io/en/stable/).
The final credential file must be created locally by the root operator at
`/var/lib/bynet-acme/credentials/ovh.ini`, owned by `root:root`, mode **`0600`**.
The renderer neither reads nor copies this file. Never submit secrets to chat or
put them in the JSON plan. Template fields are:

```ini
dns_ovh_endpoint = ovh-eu
dns_ovh_application_key = REPLACE_LOCALLY_APPLICATION_KEY
dns_ovh_application_secret = REPLACE_LOCALLY_APPLICATION_SECRET
dns_ovh_consumer_key = REPLACE_LOCALLY_CONSUMER_KEY
```

Create dedicated DNS zone API credentials separate from existing **DynHost**
credentials. Do not copy, replace or repurpose the existing DynHost credentials.
The requested scopes are `GET /domain/zone/` plus `GET`, `PUT`, `POST`, and `DELETE`
on `/domain/zone/<zone>/*`. The rendered scopes substitute only the validated zone;
they do not request a wildcard covering all zones.

DNS-01 publishes challenge TXT records and does not require opening inbound
TCP port 80. It still requires working authoritative DNS, provider API access,
outbound ACME/API connectivity, and propagation time. The bundle proposes 120
seconds of propagation delay; the root operator must validate that timing.
Issuance success does not prove that the VPN endpoint is reachable.

## Operator-only issuance and renewal

Review `operator-steps.txt` before executing any command. First inspect existing
host state and conflicts and preserve a rollback path. The file prepares
`/var/lib/bynet-acme/{config,work,logs,credentials}` and separate `staging` and
`production` children under config/work/logs. Every directory is `root:root`
mode `0700`. Both generated CLI configuration files must be installed as
`config/<environment>/cli.ini`, `root:root` mode `0600`; the credential file also
requires `0600`. No existing global Certbot lineage or timer is changed.

The rendered commands explicitly select the CLI config, DNS authenticator,
ACME server, credentials path, state directories, and fixed certificate name
`bynet`. They request noninteractive operation and agreement to the CA terms.
The operator must review those terms before execution. They use email-less ACME
registration to avoid collecting personal data in the plan; separate certificate
expiry monitoring is required.

Run the isolated staging `certonly` command first. Its certificate is untrusted
test output and must never be deployed to the runtime. Inspect TXT cleanup and
the result, then separately run the production `certonly` command. Finally,
the generated production `renew --dry-run` command tests renewal through the CA
staging service, using an explicit `--server` override. This is necessary because
the production CLI configuration specifies a server, which overrides Certbot's
usual dry-run staging default ([Certbot server selection](https://eff-certbot.readthedocs.io/en/latest/using.html#changing-the-acme-server)).
**Certbot's `--dry-run` performs live network/DNS operations**;
the renderer's `--dry-run` is entirely offline. None of these live steps has been
performed or validated by development tests.

The service selects only the dedicated production lineage and uses an explicit
CLI configuration. It runs as root with `UMask=0077`, no capabilities, a protected
filesystem, writable access to the dedicated ACME tree, and read-only access to
its credentials directory. Command stdout/stderr are discarded; Certbot's own
logs stay in the root-only log tree. The timer schedules renewal at 03:00 and 15:00 in the
host's timezone, with up to one hour of randomized delay and persistent catch-up.
Installation/enabling/startup remain separate root-operator actions. Review the
unit against the actual host's systemd and Certbot installation first.

No deploy hook, runtime restart or certificate promotion is implemented.
Directory hooks are disabled with `--no-directory-hooks`; keep pre/post/deploy
hooks out of the dedicated renewal configuration until a reviewed integration
exists. Renewal changes Certbot's stored files only; active runtime workers will
not automatically switch certificates. Monitor renewal failures and the
certificate actually served, not just the Certbot lineage expiry date.

## Runtime integration and remaining work

Production Certbot paths are
`/var/lib/bynet-acme/config/production/live/bynet/fullchain.pem` and
`/var/lib/bynet-acme/config/production/live/bynet/privkey.pem`. These are
Certbot-managed symlinks inside root-only state. **Do not point the runtime at
them directly.** Runtime inputs must be regular files owned by its UID with mode
`0600` or `0400` and one hard link. A future root deploy hook must validate a
matched certificate/key snapshot, stage owner-private regular files, coordinate
safe activation/restart and retain rollback material. Preserve management
access and existing services and perform post-change verification. That hook
and automatic deployment are outside this stage.

The runtime TLS preflight now uses `getattr(settings, "tls_trust", "private_ca")`
so settings without the new attribute keep private-CA behavior. In private-CA
mode it verifies against the configured CA, without falling back to OS anchors.
System mode uses OpenSSL's default OS trust roots; it does not write a supplied
CA into the trust store. Keep runtime service trust configuration under operator
control: `SSL_CERT_FILE` and `SSL_CERT_DIR` can override OpenSSL's defaults and
must not be pointed at staging or arbitrary roots. Tests override them only for
disposable synthetic trust stores.

Both modes parse at most 16 KiB and eight distinct certificate PEM blocks,
require the leaf first, and reject malformed PEM, unknown extras and trailing
DER data. OpenSSL parses each certificate, builds the chain using supplied
intermediates as **untrusted** chain material, and checks current validity,
`server_name`, TLS server purpose, and matching private key. Supplying a root in
the fullchain never makes it trusted in system mode. Keys retain the existing
16 KiB private-file bound. Command stdout is bounded while read; stderr is
discarded and errors do not include certificate contents or operational values.
Preflight does not download intermediates, perform revocation/OCSP checks, or
verify an external TLS handshake. It runs at controller startup, not continuously.

Public-CA server configurations require **default-system trust in clients**;
do not embed the old private CA or disable certificate verification. A DNS
connection endpoint and TLS `server_name` must agree with the intended service
identity. DNS changing the home's public IPv4 also requires a **separate firewall
deny refresh** (and matching runtime egress-deny configuration refresh). That
refresh is not solved by ACME or this bundle. Retain the numeric home IPv4 for
egress protection; DNS alone does not update it.

## Offline validation

Targeted local commands:

```sh
python3 -m unittest discover -s tests -p test_bynet_system_tls.py -v
python3 -m unittest discover -s tests -p test_bynet_certificate_bundle.py -v
python3 -m unittest discover -s tests -p test_bynet_runtime.py -v
```

TLS tests generate disposable roots, intermediates, leaves and keys using actual
OpenSSL. They exercise trusted-chain success and rejection of untrusted roots,
missing intermediates, wrong hostname/key, expiration, unsuitable TLS purpose,
malformed fullchains and oversized output, plus legacy private trust and startup
integration. Renderer tests use synthetic reserved DNS names and check injection
boundaries, zone membership, isolated renewal commands, credential placeholders,
private files, symlink rejection, no overwrite and no execution/network behavior.
The filesystem tests simulate only `/tmp` root ownership when the sandbox maps
that owner; production ancestor validation remains strict.

Real OVH authorization, DNS propagation and cleanup, CA issuance/renewal,
installation compatibility, client trust, certificate activation/restart,
firewall refresh, rollback and external-network connectivity remain untested.
This work does not establish live readiness or connectivity through every
network restriction.
