#!/usr/bin/env python3
"""Render private customer HTTPS host artifacts; never inspect or apply a host."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import bynet_host_bundle as base
from scripts import bynet_public_gateway as gateway


TABLE = "bynet_public_stage"
BACKEND_PORT = 8789
LISTEN_PORT = 8443
PUBLIC_PORT = 443
ADMIN_PORT = 8788
CONFIG = "/var/lib/bynet-public/config/gateway.json"
STORAGE = "/var/lib/bynet-public/storage"
GATEWAY_TLS = "/var/lib/bynet-gateway-tls"
RUNTIME_TLS = "/var/lib/bynet-public-tls"
CERTIFICATE = f"{GATEWAY_TLS}/current/fullchain.pem"
PRIVATE_KEY = f"{GATEWAY_TLS}/current/privkey.pem"
COMPAT_COMMENT = "bynet-public-backend-reply-v1"
# Reserved connection mark, not a packet/routing mark. Requires operator
# verification that no other host policy assigns or consumes this value.
GATEWAY_FLOW_MARK = "0x42594e32"
GATEWAY_FLOW_COMMENT = "bynet-gateway-flow-v2"

FIELDS = frozenset((
    "release_dir", "gateway_binary", "gateway_sha512", "bynet_uid", "ingress_uid",
    "gateway_uid", "listen_ipv4", "egress_interface", "public_host",
    "data_port_start", "api_port_start",
))
PlanError = base.PlanError
require = base.require


def validate_plan(value):
    """Validate declarations only; installed files/accounts/rules are not read."""
    require(type(value) is dict and value.keys() == FIELDS, "Plan fields do not match the schema.")
    p = value.copy()
    require(type(p["release_dir"]) is str and re.fullmatch(
        r"/opt/bynet/releases/[A-Za-z0-9][A-Za-z0-9_-]{0,63}", p["release_dir"]) is not None,
        "Invalid release directory.")
    require(type(p["gateway_binary"]) is str, "Invalid gateway binary path.")
    binary = re.fullmatch(
        r"/opt/bynet-public/releases/caddy-v(2\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2}))-(amd64|arm64)/caddy",
        p["gateway_binary"])
    require(binary is not None and tuple(map(int, binary[1].split("."))) >= gateway.REVIEWED_CADDY_VERSION,
            "Use a versioned gateway binary at the reviewed security baseline.")
    require(type(p["gateway_sha512"]) is str and re.fullmatch(r"[a-f0-9]{128}", p["gateway_sha512"]),
            "A canonical public-binary SHA512 pin is required.")
    uids = [p[key] for key in ("bynet_uid", "ingress_uid", "gateway_uid")]
    require(all(base.integer(uid, 100, 4294967294) and uid not in (65534, 65535) for uid in uids)
            and len(set(uids)) == 3, "Use three distinct dedicated UIDs.")
    require(type(p["listen_ipv4"]) is str, "Invalid listen address.")
    try:
        address = ipaddress.IPv4Address(p["listen_ipv4"])
    except ipaddress.AddressValueError:
        raise PlanError("Invalid listen address.") from None
    private = [network for network in base.PRIVATE_IPV4 if address in network]
    require(str(address) == p["listen_ipv4"] and bool(private)
            and address not in (private[0].network_address, private[0].broadcast_address),
            "Use an explicit RFC1918 unicast listen address.")
    require(type(p["egress_interface"]) is str and re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_.-]{0,14}", p["egress_interface"]) is not None
        and p["egress_interface"] != "lo", "Invalid ingress/egress interface.")
    try:
        gateway.render_config(public_host=p["public_host"], public_port=PUBLIC_PORT)
    except gateway.GatewayError:
        raise PlanError("Invalid canonical public hostname.") from None
    require(all(base.integer(p[key], 1024, 65536 - base.SLOTS)
                for key in ("data_port_start", "api_port_start")), "Invalid existing port allocation.")
    data = set(range(p["data_port_start"], p["data_port_start"] + base.SLOTS))
    api = set(range(p["api_port_start"], p["api_port_start"] + base.SLOTS))
    require(not data & api and not (data | api) & {ADMIN_PORT, BACKEND_PORT, LISTEN_PORT, 18444},
            "Existing allocations overlap a protected port.")
    return p


def read_plan(value):
    """Use the existing host bundle's no-follow, owner-only filesystem boundary."""
    path = base.safe_staging_path(value)
    with base.private_parent(path) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_nlink == 1,
                    "Plan must be an owner-only regular file.")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(base.MAX_PLAN_BYTES + 1)
        finally:
            os.close(fd)
    require(len(raw) <= base.MAX_PLAN_BYTES, "Plan exceeds size limit.")

    def pairs(items):
        result = {}
        for key, item in items:
            require(key not in result, "Duplicate JSON field.")
            result[key] = item
        return result

    def constant(_):
        raise PlanError("Invalid JSON number.")

    try:
        return validate_plan(json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant))
    except (ValueError, UnicodeError, RecursionError):
        raise PlanError("Invalid operator plan.") from None


def gateway_continuation_rules(p):
    """Three exact TCP rules for established, previously owner-proven replies.

    Put the handshake marker in gateway_output immediately before the existing
    TCP reply accept. The other two go in output after the gateway UID jump
    and before the original TCP reply drop. Missing metadata is not itself
    proof; it needs the exact conntrack mark from an approved SYN-ACK.
    No change to UDP, backend, inbound or original-direction permissions.
    """
    prefix = (f'oifname "{p["egress_interface"]}" ip saddr {p["listen_ipv4"]} '
              f'tcp sport {LISTEN_PORT} ct direction reply')
    mark = f'{prefix} meta skuid {p["gateway_uid"]} ct state established tcp flags & (syn | ack) == (syn | ack) ct mark 0x00000000 ct mark set {GATEWAY_FLOW_MARK} accept comment "{GATEWAY_FLOW_COMMENT}-handshake"'
    deny = f'{prefix} meta skuid != {p["gateway_uid"]} drop comment "{GATEWAY_FLOW_COMMENT}-foreign"'
    continuation = f'{prefix} ct state established ct mark {GATEWAY_FLOW_MARK} tcp flags & syn == 0 accept comment "{GATEWAY_FLOW_COMMENT}-continuation"'
    return mark, deny, continuation


def nft_rules(p):
    """Only our table is executable; existing bynet_stage needs a separate review."""
    lines = [
        "# Private operator artifact; one atomic create-only transaction.",
        "# Does not amend bynet_stage or bypass another base chain's drop.",
        f"create table inet {TABLE}",
        f"add chain inet {TABLE} input {{ type filter hook input priority -20; policy accept; }}",
        f"add chain inet {TABLE} output {{ type filter hook output priority -20; policy accept; }}",
        f"add chain inet {TABLE} gateway_output",
    ]

    def rule(chain, expression):
        lines.append(f"add rule inet {TABLE} {chain} {expression}")

    rule("input", f'iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {BACKEND_PORT} accept')
    for protocol in ("tcp", "udp"):
        rule("input", f'iifname "{p["egress_interface"]}" ip daddr {p["listen_ipv4"]} {protocol} dport {LISTEN_PORT} ct state {{ new, established }} accept')
        rule("input", f'{protocol} dport {{ {LISTEN_PORT}, {BACKEND_PORT} }} ct direction original drop')
    # Positive UID allow then unconditional endpoint drop also denies packets
    # without usable socket ownership metadata. Root is not an exception.
    rule("output", f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {BACKEND_PORT} meta skuid {p["gateway_uid"]} ct direction original ct state {{ new, established }} accept')
    rule("output", f'oifname "lo" ip daddr 127.0.0.1 tcp dport {BACKEND_PORT} drop')
    # An unrelated process claiming the vacant backend port cannot reply to the
    # gateway. The expected backend UID still needs bynet_stage compatibility.
    rule("output", f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {BACKEND_PORT} meta skuid {p["bynet_uid"]} ct direction reply ct state established accept')
    rule("output", f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {BACKEND_PORT} ct direction reply drop')
    rule("output", f'meta skuid {p["gateway_uid"]} jump gateway_output')
    rule("gateway_output", "meta nfproto ipv6 reject with icmpx type admin-prohibited")
    for protocol in ("tcp", "udp"):
        listener_reply = (f'oifname "{p["egress_interface"]}" ip saddr {p["listen_ipv4"]} '
                          f'{protocol} sport {LISTEN_PORT} ct direction reply')
        if protocol == "tcp":
            mark, deny, continuation = gateway_continuation_rules(p)
            rule("gateway_output", mark)
        rule("gateway_output", f"{listener_reply} ct state established accept")
        # A known different UID is denied; only a marked non-SYN continuation
        # can survive loss of socket metadata after the approved handshake.
        if protocol == "tcp":
            rule("output", deny)
            rule("output", continuation)
        rule("output", f"{listener_reply} drop")
    rule("gateway_output", "reject with icmpx type admin-prohibited")
    return "\n".join(lines) + "\n"


def compatibility_rule(p):
    """A rule expression for operator review, never part of our apply transaction."""
    return (f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 meta skuid {p["bynet_uid"]} '
            f'tcp sport {BACKEND_PORT} ct direction reply ct state established accept '
            f'comment "{COMPAT_COMMENT}"')


def _app_unit(p, *, customer):
    dependencies = "bynet-firewall.service bynet-public-firewall.service"
    if not customer:
        dependencies += " bynet-public-api.service"
    identity = "bynet" if customer else "bynet-public"
    uid = p["bynet_uid" if customer else "gateway_uid"]
    command = (f'/usr/bin/python3 {p["release_dir"]}/scripts/bynet_admin.py --state {base.STATE} '
               f'serve-public --port {BACKEND_PORT} --config {base.RUNTIME_CONFIG}') if customer else (
               f'{p["gateway_binary"]} run --config {CONFIG}')
    checksum = "" if customer else (
        "ExecStartPre=/usr/bin/python3 -c 'import hashlib,sys;"
        f'f=open("{p["gateway_binary"]}","rb");h=hashlib.sha512();'
        '[h.update(b) for b in iter(lambda:f.read(1048576),b"")];f.close();'
        f'sys.exit(h.hexdigest()!="{p["gateway_sha512"]}")' + "'\n")
    inaccessible = (f"/var/lib/bynet-ingress /var/lib/bynet-public {GATEWAY_TLS}" if customer
                    else f"/var/lib/bynet /var/lib/bynet-ingress -{RUNTIME_TLS}")
    writable = base.STATE if customer else STORAGE
    access = f"ReadWritePaths={writable}\nInaccessiblePaths={inaccessible}\n"
    upholds = "Upholds=bynet-public-gateway.service\n" if customer else ""
    xdg = "" if customer else f"Environment=XDG_DATA_HOME={STORAGE}\nEnvironment=XDG_CONFIG_HOME={STORAGE}/config\n"
    return f"""[Unit]
Description=ByNet {'customer-only backend' if customer else 'customer HTTPS gateway'}
Wants=network-online.target
After=network-online.target {dependencies}
Requires={dependencies}
BindsTo={dependencies}
{upholds}
[Service]
Type=simple
User={identity}
Group={identity}
Slice=bynet.slice
WorkingDirectory={p['release_dir']}
ExecStartPre=/usr/bin/python3 -c 'import os,sys;sys.exit(os.getuid()!={uid})'
{checksum}ExecStart={command}
Restart=on-failure
RestartSec=5s
UMask=0077
Environment=GOMAXPROCS=2
Environment=PYTHONDONTWRITEBYTECODE=1
{xdg}NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictSUIDSGID=yes
LockPersonality=yes
{access}LimitCORE=0
KillMode=control-group
TimeoutStopSec=20s
TasksMax=512
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
"""


def render(plan):
    """Return deterministic text artifacts; all installation remains operator-owned."""
    p = validate_plan(plan)
    directory = p["release_dir"] + "/host-public"
    caddy = gateway.render_config(
        public_host=p["public_host"], public_port=PUBLIC_PORT, listen_ipv4=p["listen_ipv4"],
        listen_port=LISTEN_PORT, storage_root=STORAGE,
        certificate_file=CERTIFICATE, key_file=PRIVATE_KEY)
    firewall = f"""[Unit]
Description=ByNet customer HTTPS isolated firewall table
Wants=network-online.target
After=network-online.target bynet-firewall.service
Requires=bynet-firewall.service
BindsTo=bynet-firewall.service
Before=bynet-public-api.service bynet-public-gateway.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=root
Group=root
Slice=bynet.slice
ExecStartPre=/usr/sbin/nft -c -f {directory}/bynet-public.nft
ExecStart=/usr/sbin/nft -f {directory}/bynet-public.nft
ExecStop=/usr/sbin/nft -f {directory}/bynet-public-stop.nft
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
KillMode=control-group
TimeoutStartSec=20s
TimeoutStopSec=20s
TasksMax=512
StandardOutput=null
StandardError=null
"""
    prerequisite = f"""OPERATOR PREREQUISITE; THIS FILE IS NOT AN NFT APPLY FILE.
The existing inet bynet_stage / bynet_output policy rejects loopback replies from
TCP source {BACKEND_PORT}. An accept in {TABLE} cannot override that reject.
Before starting customer services, back up and review the deployed private
bynet.nft and live inet bynet_stage / bynet_output chain. In the actual chain named
bynet_output, place exactly this rule BEFORE the ip daddr @denied_ipv4 reject:

{compatibility_rule(p)}

For a live insertion, the operator must inspect the current denied_ipv4 rule's
handle and use nft's insert-before-handle form for that exact rule. Do not copy
an unverified numeric handle or insert after the reject. Update the persistent
private bynet.nft as well. This renderer does not execute or generate an
automatic mutation command against bynet_stage.

Verify the table, chain, interface, addresses, UID {p['bynet_uid']}, TCP source
port {BACKEND_PORT}, reply direction, established state, and unique comment
{COMPAT_COMMENT}. Record the newly assigned rule handle privately for rollback.
The configured existing admin port must remain {ADMIN_PORT}; worker and stats
allocations must exactly match this plan and remain disjoint from {LISTEN_PORT},
{ADMIN_PORT}, {BACKEND_PORT}, and 18444.

A successful render does not verify this prerequisite. Missing compatibility
keeps backend responses blocked; starting systemd units is not a readiness test.
Cold regeneration of the original host bundle omits this allowance, so every
future bynet_stage replacement requires the same explicit reviewed amendment.
Other base-chain drops can still block the gateway and must be inspected.
"""
    rollback = f"""Operator-only rollback; this file is not executable.
Stop bynet-public-api.service and bynet-public-gateway.service together in one
systemctl transaction: the backend upholds the gateway. Verify only these two
app cgroups are empty. Do not stop or kill the existing ByNet runtime/admin or
other processes merely because they share the bynet UID.
After both public app cgroups are empty, re-check the privately recorded
compatibility rule handle in inet bynet_stage / bynet_output.
Delete only the rule whose full expression and comment {COMPAT_COMMENT} still
match this reviewed plan; handles can change or be reused. Restore the matching
persistent rule-file change from the inspected backup without overwriting
unrelated later changes. Never flush, destroy or replace bynet_stage for this
public-only rollback.
Then stop bynet-public-firewall.service. Its ExecStop destroys only inet {TABLE}.
If cleanup failed, first re-verify both app cgroups are empty, then use only this
bundle's bynet-public-stop.nft. Disable only public units enabled for this stage.
Keep accounts, private state, configs, certificate files and release files for
inspection and recovery. No router/NAT commands are generated or authorized by this artifact.
Verify existing management access and home/ByNet services separately.
"""
    return {
        "bynet-public-api.service": _app_unit(p, customer=True),
        "bynet-public-gateway.service": _app_unit(p, customer=False),
        "bynet-public-firewall.service": firewall,
        "bynet-public.nft": nft_rules(p),
        "bynet-public-stop.nft": f"# Requires nft destroy-table support.\ndestroy table inet {TABLE}\n",
        "gateway.json": json.dumps(caddy, indent=2, sort_keys=True) + "\n",
        "BYNET_STAGE_PREREQUISITE.txt": prerequisite,
        "ROLLBACK.txt": rollback,
    }


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Invalid command arguments. Use --help.\n")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--plan", required=True, help="Absolute owner-only JSON plan in private staging.")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dry-run", action="store_true", help="Validate only; report sanitized readiness flags.")
    modes.add_argument("--output", help="Absolute NEW private artifact directory.")
    args = parser.parse_args(argv)
    try:
        artifacts = render(read_plan(args.plan))
        if not args.dry_run:
            base.write_bundle(args.output, artifacts)
        print(json.dumps({
            "dry_run": args.dry_run, "plan_valid": True, "artifact_count": len(artifacts),
            "artifacts_written": not args.dry_run, "host_readiness_verified": False,
            "existing_firewall_amendment_required": True, "credentials_included": False,
        }, sort_keys=True))
        return 0
    except (OSError, ValueError, UnicodeError, RecursionError):
        print('{"error":"Cannot validate or render private public-host artifacts."}', file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
