# ByNet customer HTTPS host artifacts

## Scope and mandatory compatibility prerequisite

`scripts/bynet_public_host.py` prepares a private, deterministic host bundle for
the customer boundary described in [bynet-public-gateway.md](bynet-public-gateway.md).
It does not inspect a live host, run commands, bind sockets, install accounts or
services, copy certificates, read credentials, or apply firewall/router changes.
The existing `scripts/bynet_host_bundle.py` is reused for its private file
handling and is not modified.

**A separate new nftables table cannot make this work by itself.** The current
`inet bynet_stage` output chain sends the `bynet` UID to `bynet_output`.
Its loopback reply allowance covers only worker, stats and administration source
ports. Replies from the new customer backend source port **8789** instead reach
the reserved-address rejection for 127.0.0.0/8.

An accept in the new table cannot reverse that rejection. Before activation,
the root operator must back up, review and persistently amend the deployed
`bynet.nft`, then make the same narrow amendment in the live existing table.
The generated `BYNET_STAGE_PREREQUISITE.txt` contains the exact numeric-UID rule
for that plan:

```text
oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 meta skuid BYNET_UID tcp sport 8789 ct direction reply ct state established accept comment "bynet-public-backend-reply-v1"
```

`BYNET_UID` above is explanatory; the artifact contains the validated numeric
value. For the persistent command-format nft file, prefix the expression with
`add rule inet bynet_stage bynet_output ` on the same line. The bare
expression is not a standalone nft command. Always validate the complete
persistent file with `nft -c -f` before installation; live table success alone
does not prove cold-start syntax. Insert it in **`inet bynet_stage / bynet_output`, before
`ip daddr @denied_ipv4 reject`**. Do not append it after the rejection. Do not
replace it with a general established-flow, loopback, or UID allowance.

The compatibility artifact is text, not an automatic mutation script. For a live
insertion, inspect the target rejection rule's current handle and use nft's
insert-before form supported on that target. Verify the resulting rule's full
expression and unique comment, then record its newly assigned handle privately.
For rollback, re-read and compare that handle's full rule before deleting it;
handles may change or be reused. Also restore the matching persistent rule-file
change without overwriting unrelated later changes.

This prerequisite remains explicit even when rendering succeeds. The output
always reports `host_readiness_verified: false` and
`existing_firewall_amendment_required: true`. The current base bundle generator
does not include the new allowance, so future cold regeneration/replacement of
`bynet_stage` needs the same reviewed amendment.

The nftables primary documentation explains why accepts do not override other
base-chain drops:
[base-chain priority](https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains)
and [ruleset evaluation / rule handles](https://netfilter.org/projects/nftables/manpage.html).

## Plan and offline invocation

All eleven fields are required; unknown fields and implicit defaults are
rejected.

| Field | Contract |
| --- | --- |
| `release_dir` | `/opt/bynet/releases/<safeid>`; 1–64 ASCII letters/digits/underscores/hyphens, beginning with a letter or digit. |
| `gateway_binary` | `/opt/bynet-public/releases/caddy-v<2.x.y>-<amd64 or arm64>/caddy`; canonical decimal version components, at least the reviewed Caddy 2.11.9 baseline. |
| `gateway_sha512` | Exactly 128 lowercase hex characters; SHA512 of the extracted public executable from an operator-verified official release, not the archive checksum. |
| `bynet_uid` | Existing dedicated `bynet` account UID. |
| `ingress_uid` | Existing dedicated `bynet-ingress` UID. |
| `gateway_uid` | Dedicated nonlogin `bynet-public` UID; distinct from both other UIDs. |
| `listen_ipv4` | Canonical RFC1918 unicast IPv4 address, matching the intended gateway interface. Aggregate network/broadcast values are rejected; actual subnet validation remains an operator check. |
| `egress_interface` | Same ingress/reply interface, 1–15 ASCII characters matching `[A-Za-z][A-Za-z0-9_.-]{0,14}`, excluding `lo`. |
| `public_host` | Canonical lowercase DNS hostname accepted by the gateway renderer. No URL, port, wildcard, uppercase, trailing dot or IP literal. |
| `data_port_start` | Declared existing 20-port worker allocation; must agree with the deployed base plan. |
| `api_port_start` | Declared existing 20-port stats allocation; must agree with the deployed base plan. |

UIDs are integers 100–4294967294, excluding 65534 and 65535; booleans are not
integers for this schema. The two 20-port allocations must be disjoint, start
between 1024 and 65516, and exclude 8443, 8788, 8789 and protected port 18444.
The existing private administration port is required to remain **8788** for
this host contract. The renderer cannot verify what is actually deployed.

The customer backend port is fixed at **8789**, the gateway listener at **8443**,
and the public URL port at **443**. These are not plan overrides.

Use an operator-selected private staging path:

```text
python3 scripts/bynet_public_host.py --plan /home/OPERATOR/private-stage/public-plan.json --dry-run
python3 scripts/bynet_public_host.py --plan /home/OPERATOR/private-stage/public-plan.json --output /home/OPERATOR/private-stage/public-bundle
```

The existing host-bundle filesystem contract applies: canonical absolute paths
below /home, /root, /tmp or /var/tmp; safe path components; no-follow directory
walks; safe root/operator-owned ancestors; an existing operator-owned immediate
parent with mode 0700. Plans must be singly linked regular owner-only 0400/0600
files, at most 16 KiB, containing strict UTF-8 JSON. Duplicate fields and nonfinite
numbers are rejected.

Dry-run writes nothing. Output creates a new 0700 directory containing eight
0600 artifacts, using exclusive no-follow writes and fsync. Existing output is
not reused. A failed write can leave a private incomplete directory for review.
Diagnostics expose only fixed errors, counts and flags, never plan values or
input/output paths. No credentials or certificate contents are inputs or outputs.

## Artifacts and fixed paths

| Artifact | Operator installation destination or role |
| --- | --- |
| `bynet-public-api.service` | Customer-only backend unit |
| `bynet-public-gateway.service` | Caddy gateway unit |
| `bynet-public-firewall.service` | Isolated root firewall unit |
| `bynet-public.nft` | `<release_dir>/host-public/bynet-public.nft` |
| `bynet-public-stop.nft` | `<release_dir>/host-public/bynet-public-stop.nft` |
| `gateway.json` | `/var/lib/bynet-public/config/gateway.json` |
| `BYNET_STAGE_PREREQUISITE.txt` | Exact separate base-firewall amendment and verification instructions |
| `ROLLBACK.txt` | Narrow operator rollback sequence |

The gateway's fixed private paths are:

| Use | Path |
| --- | --- |
| Config | `/var/lib/bynet-public/config/gateway.json` |
| Full certificate chain | `/var/lib/bynet-gateway-tls/current/fullchain.pem` |
| Private leaf key | `/var/lib/bynet-gateway-tls/current/privkey.pem` |
| Writable Caddy storage | `/var/lib/bynet-public/storage` |

The gateway configuration comes from the already-reviewed renderer. It loads the
operator-provisioned certificate files, disables automatic HTTPS management and
Caddy administration, preserves public Host/Origin/raw-URI restrictions, fixes
the only upstream to 127.0.0.1:8789, and retains no-store/log-discard behavior.
No internal CA, ACME/DNS challenge or certificate issuance is configured by the
host bundle. Root owns provisioning and renewal; the gateway UID is not granted
Internet or DNS access for these activities.

Use a full chain and a certificate that functions with this restricted
connectivity. Any Caddy certificate-related network attempt is subject to the
same egress denial; this renderer does not grant an OCSP or other exception.
Certificate trust, expiry, renewal and any stapling requirements remain an
operator acceptance check.

Keep the gateway config and storage directories private (0700), with a 0600
gateway-owned configuration file. Provision the gateway TLS parent and its
real `current` directory as root-owned 0711 directories. Install the two
singly linked regular PEM files as 0400 owned by the dedicated gateway UID.
The transport runtime can receive its own 0400 copy under
`/var/lib/bynet-public-tls/current`, owned by the runtime UID. Provision any
runtime TLS directory before starting Caddy so its mount namespace masks
that tree. The customer backend masks the gateway TLS directory. Its
`Settings.load()` reads both runtime PEM files even in system-trust mode,
so the backend retains read access to the runtime copy under their shared UID.
These masks restrict access through ordinary filesystem paths. Stronger
process and key isolation requires separate identities and a settings loader
that can serve customer profiles without opening the transport key.
The gateway mount namespace keeps its config and TLS files read-only.
Install versioned
release code and executables root-owned and unwritable by service users; keep
root-only nft artifacts in the separate 0700 host-public directory. No ownership
or permission operation is performed by the renderer.

The renderer does not verify installed executable bytes. Instead, the gateway
unit checks the supplied SHA512 against the executable before every startup,
after checking its effective UID. This is a fixed Python command, not a shell
pipeline. Binary/version/checksum provenance must first be verified by the root
operator. All release and executable ancestors must be root-owned,
non-symlinked and unwritable by service UIDs, so a service cannot replace the
binary between verification and execution.

## Service identities and lifecycle

The backend runs:

```text
/usr/bin/python3 <release_dir>/scripts/bynet_admin.py --state /var/lib/bynet/state serve-public --port 8789 --config /var/lib/bynet/config/runtime.json
```

It uses the existing `bynet` UID and owner-only state/config model. It has no
`--runtime` flag and does not launch transport workers. Its private mount view
allows persistent writes only to the existing state directory; the ingress
and public-gateway private trees are inaccessible.

Caddy runs as the distinct `bynet-public` user/group, executes the pinned
versioned binary, and can persist writes only below its storage directory.
The ByNet state/config tree and ingress tree are inaccessible. Config and TLS
files are read-only in its service mount namespace.

Both apps use an empty capability set, `NoNewPrivileges`, strict system
protection, private temporary directories, home/kernel/control-group protection,
mode-0077 umask, core dumps disabled, and only AF_UNIX/AF_INET/AF_INET6. All
stdout/stderr is discarded. They share the existing `bynet.slice` resource
budget, which must be reviewed with the added process. No new resource guarantee
is claimed.

Both apps require, bind to, and start after the existing
`bynet-firewall.service` and the new `bynet-public-firewall.service`. The
gateway additionally requires, binds to and starts after the customer backend.
The backend upholds the gateway, following the existing runtime/ingress pattern:
**starting the customer backend can start the gateway**, and a recovered backend
reactivates a stopped gateway. Stopping only the gateway is not a maintenance
mode while the backend is active.

The new firewall unit itself binds to and starts after the existing firewall.
Normal systemd ordering stops the apps before their firewall table disappears.
External deletion of an nft table does not notify systemd; these dependencies
are not protection against arbitrary out-of-band firewall modification.

The oneshot firewall is the only new unit with privilege: root,
CAP_NET_ADMIN only, AF_UNIX/AF_NETLINK. It checks then applies the own-table
transaction. Apply begins with exclusive `create table`; a stale or foreign
existing table causes a hard failure, not adoption or replacement. Shutdown
uses `destroy table inet bynet_public_stage` only. Target nft must support
these commands. Systemd must support `Upholds` (249 or later), as already
required by the existing runtime/ingress units.

Primary service references:
[unit dependencies](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html)
and [ExecStartPre failure behavior](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html).

## Isolated firewall policy

Only `inet bynet_public_stage` is created or destroyed by the generated nft
files. Its input/output hooks use priority -20 and policy accept. There is no
NAT, forward hook, global flush, sysctl modification or router command.

Input admits the exact configured LAN address/interface on port 8443 for TCP
and UDP. Caddy opens only the TCP listener for HTTP/1.1 and HTTP/2. Map
external TCP 443 to internal TCP 8443 and leave UDP unmapped. The backend
accepts only IPv4 loopback traffic.
Other original-direction traffic to 8443 or 8789 is dropped, including IPv6
and external backend requests. Original-direction checks prevent these drops
from capturing unrelated reply traffic whose destination happens to be an
ephemeral port equal to a reserved port.

Output protects 127.0.0.1:8789 before the gateway UID chain. A positive gateway
UID allow is followed by an unconditional endpoint drop, so every other UID
(including root, ByNet and ingress) and missing ownership metadata is denied.
The check also applies to established attempts. Reply-direction packets from
source port 8789 similarly require the expected ByNet UID and established state,
followed by a fallback drop. An unrelated local process that claims a vacant
backend port cannot complete that proxy connection under this policy. Native
socket-owner metadata and TCP behavior still require target-kernel validation.
The gateway UID can send only:

1. Original-direction new/established IPv4 TCP from 127.0.0.1 to
   127.0.0.1:8789.
2. Established reply-direction TCP/UDP from the exact LAN address and source
   port 8443 over the exact configured interface.

For TCP only, a SYN-ACK from the expected gateway UID in the exact established
reply direction records a reserved connection mark if the previous mark is
zero. After the gateway UID jump, a known different UID is denied. A packet
without socket owner metadata may continue an already owner-proven TCP flow
only with the exact reserved connection mark, established reply direction,
interface, source address and port, and no SYN flag. Unmarked continuations,
new handshakes without the owner proof, foreign UIDs and all other original
fallback drops remain denied. UDP and the loopback backend ownership boundary
are unchanged. This is connection provenance, not a general established-flow
exception or permission to start new connections. The reserved mark must
not be assigned by another host policy; check for conflicts before deployment.
An unrelated service can still originate a connection using local port 8443
or receive its upstream replies.

Every other gateway-UID packet is rejected, including private/LAN/Internet
connections, DNS, alternative loopback services, new connections using source
8443, established original-direction connections and IPv6. There is no blanket
established-flow exception. Other UIDs retain unrelated traffic.

This does not create an exhaustive application sandbox: AF_UNIX access,
ownership, supplementary groups and other host facilities need the usual
dedicated-account review. The gateway account must not run unrelated software.

The separate base-firewall amendment allows only the ByNet UID's established
reply packets from 8789 to loopback. It grants no ByNet-originated new
connection, no external listener and no administration access. The new
gateway-only endpoint restriction still applies in its own table.

While the table is active, backend staging checks must run under the gateway
UID; root is not an implicit bypass. Check unauthenticated `/app/` with the
correct loopback Host to avoid handling a real customer token in a test command.
The existing synthetic HTTP/Caddy suites use ephemeral loopback ports and are
unaffected. Local connections to the gateway's LAN address travel through
loopback and are intentionally not admitted by the LAN interface rule; use a
separate reviewed LAN client for the deployed HTTPS listener.

## Root operator deployment sequence

These are review and sequencing requirements, not actions executed by the
renderer or tests.

1. Prepare and inspect the private plan and artifacts. Check the existing
   bynet/ingress UIDs, actual data/stats allocations, administration port 8788, selected
   interface/address and unused ports 8443/8789. Inspect other base chains and
   existing management/home-service behavior; take a private backup and record
   the rollback baseline.
2. Verify the official Caddy release, extracted executable hash, version and
   target architecture. Place the root-owned immutable executable in its exact
   versioned path. Prepare the separate nonlogin gateway identity, minimal
   groups, private config/TLS/storage trees and readable release. Do not grant
   that UID access to ByNet state. Root copies and verifies certificates;
   no secret is passed through this renderer.
3. Persistently amend the deployed private `bynet.nft` with the exact
   compatibility rule, after reviewing the diff. Preserve every existing
   restriction. Prepare the same live amendment using freshly inspected rule
   handles, but do not assume that a file edit has changed the active table.
4. Install only the reviewed new units/nft files/config at their declared
   paths. Validate target unit directives and nft syntax on a controlled
   disposable target before host activation. Inspect config, leaf/key match,
   full chain, hostname, expiry and the public origin; validate Caddy with
   appropriate private storage and permissions.
5. Start the new public firewall while keeping both public apps stopped.
   Its dependency requires the base firewall. Apply the narrow live
   `bynet_stage` amendment under root control, before the existing rejection.
   Verify the exact rule, its single comment, UID, direction/state and new
   handle; record the handle privately. Verify both private table files agree
   with the live policy.
6. Start the customer backend/gateway only after all prerequisites pass.
   Starting the backend can activate Caddy through `Upholds`. Verify effective
   UIDs, cgroups, listeners, local gateway-only backend access, wrong-UID denial,
   public administration denial and Caddy's constrained egress. A running
   systemd unit is not evidence that the cross-table policy works.
7. Perform trusted HTTPS tests from a reviewed LAN client, then make any
   separately authorized DNS/NAT/firewall change needed for external port 443.
   No router command is generated here. Verify the actual public hostname,
   certificate trust, API behavior and customer phone workflow, preserving the
   recorded management and existing ByNet service behavior.

An installed host may have additional firewall policy, conntrack behavior,
certificate requirements or resource limits that this source-only stage cannot
establish.

## Rollback

Stop the public backend and gateway together and verify both app cgroups are
empty. This avoids backend `Upholds` restarting Caddy during teardown. Do not
kill every process owned by `bynet`: existing runtime/admin processes share that
UID and are outside this rollback.

Re-read the recorded compatibility rule handle. Delete only the exact expected
rule with its matching expression/comment, and restore the corresponding
persistent change using the inspected backup without discarding unrelated
updates. Never destroy or flush `bynet_stage` for this public-only rollback.

Then stop the public firewall to destroy only `bynet_public_stage`. If its
stop failed, verify both public app cgroups are still empty before using the
private stop artifact. Disable only units enabled for this stage. Preserve
accounts, state, configs, certificate files and release files for recovery.
Verify existing services and management access separately.

## Offline evidence and limits

Run:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p 'test_bynet_public_host.py'
```

The focused suite currently passes **20 tests**. It covers strict schemas and
injection/identity/port boundaries, deterministic artifacts, UID/hash preflight
behavior using synthetic in-memory bytes, unit privileges/dependencies, private
filesystem contracts, diagnostics, and packet-policy regressions.

The packet model evaluates the existing and new generated policy together. It
demonstrates that the unmodified base chain rejects the 8789 reply despite the
new table accepting it, that insertion before the reject enables only the
intended reply, and that appending after the reject does not work. It also checks
gateway egress, wrong-UID backend access, IPv6 and wrong-interface denial, and
preservation of unrelated traffic.

The file fixtures stay inside the repository and model secure root-owned
deployment ancestors because a development checkout can have writable
ancestors. Files, fixture subdirectories, ownership/mode/link checks and unsafe
nested-ancestor rejection remain real; no user directory permissions are
changed and production validation is not weakened.

The tests execute no nft/systemd command, launch no service, bind no socket and
inspect no operational host state. The model is not a kernel/nft grammar test.
Native nft/systemd validation, live connection tracking, service recovery,
whole-cgroup shutdown, actual memory enforcement, certificate lifecycle,
cross-table ordering on the target and external phone validation remain root
operator acceptance work.
