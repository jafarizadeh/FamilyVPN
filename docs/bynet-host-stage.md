# ByNet isolated host artifact stage

`scripts/bynet_host_bundle.py` renders a private, deterministic bundle for operator
review. It does not install or start services, create accounts, run subprocesses,
invoke nft, inspect runtime configuration, change system files, or contact a host
or router. No credentials, TLS material, client profiles or state are inputs or
outputs. Operational addresses occur only in the private nft artifact, never in
CLI diagnostics. Keep the plan and generated bundle outside tracked files.

The operator owns installation and every live check. A successful render means
only that the plan meets the schema; `host_readiness_verified` remains false.

## Invocation and filesystem boundary

Supply a JSON plan explicitly, using exactly the schema below. `--dry-run` and
`--output` are mutually exclusive and one is required. There is no implicit output
directory, stdout artifact mode, install mode or apply mode.

```text
python3 scripts/bynet_host_bundle.py --plan /home/OPERATOR/private-stage/operator.json --dry-run
python3 scripts/bynet_host_bundle.py --plan /home/OPERATOR/private-stage/operator.json --output /home/OPERATOR/private-stage/bundle
```

`OPERATOR` is a placeholder for an operator-selected private staging path. These
examples are not deployment commands. Plan and output paths must be canonical
absolute paths below `/home`, `/root`, `/tmp` or `/var/tmp`; components match
`[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`. Empty components, trailing slashes, dot traversal,
spaces, expansions and symlinks are rejected. The immediate parent must already
exist, belong to the invoking effective UID, and have mode 0700. Ancestors must
belong to root or that UID and cannot be group/other writable, except a root-owned
sticky directory such as `/tmp`. No directories are created implicitly.

The plan must be a regular, singly linked, invoking-user-owned file with mode
0400 or 0600, at most 16 KiB, containing one UTF-8 JSON object. Duplicate/unknown
fields, nonfinite numbers and booleans in integer fields are rejected. Paths are
walked using directory descriptors and no-follow opens; the plan descriptor is
checked before reading. This is not a defense against a malicious root or another
process running under the operator's own UID.

Output must be a new directory. It is created as 0700 with eight 0600 files;
existing output is never reused or overwritten. A failed write may leave an
incomplete private directory, which the operator must discard or review. Success
is printed only after every artifact has been written and synced. Dry-run prints
only counts and validation/readiness flags and writes nothing. Errors are fixed,
sanitized messages, including argument errors.

## Exact plan schema

All fields are required; there are no optional fields or implicit values.

| Field | Contract |
| --- | --- |
| `release_dir` | `/opt/bynet/releases/<safeid>`; safe ID is 1–64 ASCII letters/digits/underscores/hyphens, beginning with a letter or digit. |
| `state_dir` | Exactly `/var/lib/bynet/state`. |
| `runtime_config` | Exactly `/var/lib/bynet/config/runtime.json`. |
| `ingress_config` | Exactly `/var/lib/bynet-ingress/config.json`. |
| `bynet_uid` | Integer 100–4294967294, excluding 65534 and 65535; dedicated nonlogin account named `bynet`. |
| `ingress_uid` | Same numeric bounds; distinct from `bynet_uid`; dedicated nonlogin account named `bynet-ingress`. |
| `listen_ipv4` | Canonical dotted IPv4 inside RFC1918, excluding each RFC1918 aggregate's network/broadcast address. The operator must also check the actual interface prefix. |
| `public_ipv4` | Canonical global unicast IPv4; excludes multicast, reserved addresses and every runtime-denied IPv4 range. Used to prevent the configured home-WAN hairpin. |
| `egress_interface` | 1–15 ASCII characters matching `[A-Za-z][A-Za-z0-9_.-]{0,14}`, excluding `lo`. Must also be the ingress interface for this stage. |
| `data_port_start` | Integer 1024–65516, beginning a complete 20-port TCP worker/relay allocation. |
| `api_port_start` | Integer 1024–65516, beginning a complete 20-port loopback stats allocation. |
| `open_slots` | List of 1–20 unique integer slots in 0–19; rendering sorts them. Only `data_port_start + slot` is admitted externally. |
| `admin_port` | Integer 1024–65535, outside both allocations. |
| `memory_high_mb` | Integer 128–1024, strictly less than `memory_max_mb`; emitted as systemd `M` units (MiB). |
| `memory_max_mb` | Integer 128–1024, slice hard limit in MiB. |

The full 20-port ranges must be disjoint even if only one slot is open. None of
the three allocations may include the protected port 18444. Privileged ports,
including SSH port 22 and HTTPS port 443, cannot be allocations. The renderer does
not inspect existing listeners, interface assignments, routing, service accounts,
ownership of installed paths or private settings.

## Artifact and process contracts

The bundle contains `bynet.slice`, `bynet-api.service`, `bynet-runtime.service`,
`bynet-ingress.service`, `bynet-firewall.service`, `bynet.nft`, `bynet-stop.nft`, and
`ROLLBACK.txt`. The operator places the reviewed nft files at
`<release_dir>/host/`; the unit paths refer to this immutable versioned location.
The staging `--output` path never becomes an executable unit path.

The rendered commands follow the inspected source contracts:

```text
/usr/bin/python3 <release_dir>/scripts/bynet_admin.py --state /var/lib/bynet/state serve --port <admin_port> --config /var/lib/bynet/config/runtime.json
/usr/bin/python3 <release_dir>/scripts/bynet_admin.py --state /var/lib/bynet/state runtime --config /var/lib/bynet/config/runtime.json
/usr/bin/python3 <release_dir>/scripts/bynet_ingress.py --config /var/lib/bynet-ingress/config.json
```

API `serve` deliberately has no `--runtime`. Runtime is a separate service.
Ingress defaults to `start` when only `--config` is supplied; this is the expected
ingress-agent CLI contract. Its current required settings are `listen_address`,
`ports` and `expected_upstream_uid`: the operator must set
`listen_address = listen_ipv4`, `expected_upstream_uid = bynet_uid`, and `ports`
to exactly the sorted `data_port_start + open_slots` values. Ingress connects only
to the same port on `127.0.0.1`, checking the accepted upstream socket's UID through
`/proc/self/net/tcp`; it does not terminate TLS or read worker keys/state. Optional
connection/time limits belong in the ingress config, not this plan.

The runtime settings contract uses `server = public_ipv4`,
`port_start = data_port_start` and the same `api_port_start`. Its TLS paths and
exact supported engine-version pin are supplied privately by the operator. The
renderer neither reads nor emits either service config. Config agreement is a
mandatory operator check, not a result of dry-run.

Both API and runtime run as `User=bynet`, `Group=bynet`, preserving the current
owner-only SQLite/TLS model. Ingress uses the separate `bynet-ingress` account
and group. Each app has a fixed Python `ExecStartPre` that fails if its effective
UID differs from the plan's numeric firewall identity; no shell is used. Accounts
and group membership must still be checked before activation. These UIDs must
not run unrelated programs because the output policy applies to the whole UID.

All three app services have no capabilities, `NoNewPrivileges`, mode-0077 umask,
private temporary directories, strict read-only system protection, home/kernel/
control-group protection, AF_UNIX/AF_INET/AF_INET6 only, `GOMAXPROCS=2`, and disabled
bytecode writes. API/runtime can persist writes only below the state directory;
private temporary files remain available. Ingress has no persistent write path
and `/var/lib/bynet` is inaccessible in its mount namespace. API/runtime cannot
access `/var/lib/bynet-ingress`. Private UNIX sockets and writable `/proc`/`/dev`
facilities are not an exhaustive application sandbox: ownership, minimal groups
and the lack of capabilities remain important boundaries.

There is no private network namespace, loopback isolation, proc hiding or syscall
deny list. Runtime subprocess/guard operation, stats calls and reading
`/proc/sys/kernel/random/boot_id` remain possible, as does ingress's socket-UID
check through `/proc/self/net/tcp`. The aggregate slice has
`MemoryHigh`, `MemoryMax` and `TasksMax=512`; each app also has `TasksMax=512`.
Applications restart on failure after 5 seconds and stop their complete cgroups
with a 20-second timeout. The memory budget still needs load testing.

App and firewall stdout/stderr are discarded, so arbitrary future diagnostics
cannot put private nft/config values into journald. Systemd lifecycle status
remains available, but this deliberately limits application troubleshooting.

## Firewall policy and lifecycle

All rules belong to `inet bynet_stage`. Its input/output hooks have priority -10
and policy accept. There is no forward hook, global flush, NAT, sysctl change,
router operation or modification to `/etc/nftables.conf`. An accept in this table
does not override a drop in another base chain. Existing host firewall policy
may still block traffic; the renderer never changes that policy.

Input permits IPv4 loopback TCP to the allocated worker, stats and admin ports.
External TCP data requires the exact private destination, exact interface and an
open slot, in new or established state. Every other TCP/UDP packet to these three
allocations is dropped, including IPv6 and closed slots. No unrelated destination
port is matched. In particular there is no broad RFC1918 ingress acceptance.
Connecting to the LAN relay address from the same host is not admitted by this
policy; use the permitted UID's worker loopback endpoint for local diagnostics.

Output checks protect stats/worker loopback endpoints before any UID-chain
established exceptions, and apply to established packets too. Only `bynet` can
connect to stats; only `bynet` or `bynet-ingress` can connect to workers. Root does
not bypass those rules: an operator diagnostic must run under the appropriate
dedicated UID, for example through an operator-controlled `runuser` invocation.
The authenticated loopback admin API remains available to other local UIDs with
the required credential; neither service UID receives arbitrary local access.

Ingress may connect only by TCP to the exact open worker ports on `127.0.0.1`.
It may send established conntrack **reply-direction** packets from its exact
listen address and open source ports on the selected interface. Every other
ingress-UID output is rejected, including new Internet/LAN connections and IPv6.

ByNet may connect to its stats ports and open data ports on `127.0.0.1`, and reply
to established loopback API/stats/worker connections. Other IPv4 output rejects
the production runtime's fixed reserved ranges and the configured public ingress
address, even for established traffic. IPv6 is rejected. Remaining new or
established public IPv4 traffic requires the specified egress interface. There
is no general established-traffic bypass before these restrictions. Other UIDs'
traffic is unaffected except at the allocated input and protected local endpoints.

Firewall activation uses `/usr/sbin/nft -c -f` and then `/usr/sbin/nft -f` on the
root-owned `bynet.nft`. This is a privileged oneshot service, the sole exception
to app capability removal: it runs as root with only `CAP_NET_ADMIN` in its
capability bounding set and AF_UNIX/AF_NETLINK. The check is not the atomicity
boundary: the apply file is one nft transaction beginning with exclusive
`create table inet bynet_stage`. An existing table, including one created between
check and apply, fails the transaction without replacing it. There is no hot
flush/reload path or automatic adoption of a stale/foreign table.

All apps `Require` and `BindTo` the firewall and start after it and
`network-online.target`. The explicit ordering makes normal systemd shutdown
stop the apps before firewall teardown. Firewall `ExecStop` loads a separate file
containing only `destroy table inet bynet_stage`; this is idempotent when absent
and requires target nft/kernel support for that command. Do not silently replace
it with a global flush or an ignored deletion error. No nft command is invoked by
the renderer or tests. External deletion of a table does not notify systemd;
`BindsTo` cannot detect arbitrary out-of-band firewall changes.

## Operator acceptance and rollback

Before any activation, the operator must privately verify:

1. An inspected backup, narrow rollback plan and baseline for management access
   and existing home services. No changes to those service units are generated.
2. The versioned release, all parents and executable engine are root-owned and
   not writable by either service UID; code is readable/executable as needed.
   `<release_dir>/host` and nft files remain root-only (0700/0600). Unit files are
   installed root-owned. The renderer cannot establish these ownership facts.
3. Dedicated nonlogin accounts map to the exact plan UIDs, have no unexpected
   supplementary groups, and are not shared by existing services. State is owned
   by `bynet` with directory 0700 and private files 0600. Runtime config, CA/TLS
   files and all traversed directories meet the existing owner-only readers'
   contract; ingress config is `bynet-ingress`-owned, singly linked, mode 0600,
   under its own private directory. Both private trees must exist before starting
   units. The renderer creates none of these files or accounts.
4. The runtime and ingress config mappings above agree with the plan. The exact
   interface/address is assigned and is unicast under its actual subnet prefix.
   The configured public address is the relevant hairpin destination. Additional
   home-WAN aliases are not known to this schema; do not assume they are blocked.
5. All 41 ports are unused and dedicated to this stage, and lie outside the
   host's active ephemeral-port allocation. Otherwise endpoint drops could block
   unrelated replies to an overlapping ephemeral port. No automatic port probes,
   routing probes, firewall inspection or sysctl changes are performed here.
6. Target systemd supports these directives and nft supports exclusive creation,
   the rendered rule syntax and idempotent `destroy table`. Validate the complete
   artifact on an operator-controlled disposable target before host installation.
   No nft/systemd installation or kernel syntax validation is claimed by this work.
7. Live checks cover wrong-UID endpoint denial, IPv6/reserved/hairpin denial,
   interface restriction, authenticated ingress, concurrent API/runtime SQLite
   access, controller leases/accounting, memory pressure, and whole-cgroup stop.
   Verify startup refusal on an existing table, dependent shutdown before table
   deletion, and preservation of pre-existing rules/services and management access.

For rollback, follow `ROLLBACK.txt`: stop only the three ByNet application units,
verify their cgroups are empty, then stop `bynet-firewall.service` to destroy only
its table. If manual cleanup is necessary after failure, verify the same process
condition before using the private `bynet-stop.nft`. Disable only the app units
enabled for this stage; preserve private state/configs and release artifacts.
Never delete the table with live stage processes. Review any existing table before
deciding it belongs to this stage. An upgrade requires this cold stop/verification
sequence and explicit startup of the reviewed replacement; restarting the firewall
does not automatically reactivate dependents. Do not use wildcard service stops.

## Offline evidence and remaining limits

Run only the focused synthetic suite:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_bynet_host_bundle.py -v
```

The tests cover deterministic output, strict schema/types/bounds, injection,
false-public addresses, full-range overlaps, file ownership/modes/link safety,
sanitized diagnostics, output exclusivity, capability/UID/CLI contracts, runtime
deny-list agreement, and an interpreter for the emitted nft predicate subset.
CLI tests fail on attempted sockets or subprocesses. File tests simulate the
required root ownership of the sticky `/tmp` ancestor because this development
sandbox maps that owner differently; no host permission is changed.

The packet interpreter is a structural/ordering regression test, not nft grammar
or kernel validation. No real service, firewall transaction, namespace, external
network, Pi/router, TLS credential or private operational config was tested.
Memory sizing, actual broadcasts/subnets, native nft/systemd compatibility,
other firewall chains, NAT/conntrack behavior and live rollback remain operator
acceptance work. Connectivity through every network restriction is not promised.

## Runtime shutdown and upstream ownership

The runtime receives SIGTERM first (KillMode=mixed, TimeoutStopSec=60s) so it can sample and close workers before the final cgroup kill. Ingress is ordered after and fate-bound to the runtime, and its mandatory expected_upstream_uid must match the dedicated ByNet account. Each upstream accepted socket is attributed by its kernel four-tuple and owner before forwarding any bytes. Missing or unexpected ownership fails closed, including when a revoked slot is rebound by an unrelated process. The shared ByNet account remains the trust boundary.

Input denials apply to conntrack's original direction. Reply traffic for unrelated outbound connections is preserved even if an ephemeral/source port overlaps the reserved ByNet range. Verify both on the target kernel before external admission.

## Automatic ingress recovery

The runtime upholds its ingress service (systemd 249 or newer). A runtime failure stops ingress via BindsTo, and a recovered runtime starts ingress again without an operator action. Per-connection kernel ownership checks still apply before any bytes pass. Stop the runtime, ingress and API together for rollback; stopping ingress alone while runtime is healthy is not a maintenance mode. Runtime and ingress write only their controlled, credential-free error messages to the journal. API request logging remains disabled.

Before relying on the memory budget, confirm that memory appears in cgroup.controllers and the slice has a numeric memory.max. A configured MemoryMax alone is not evidence that the kernel enforces it.
