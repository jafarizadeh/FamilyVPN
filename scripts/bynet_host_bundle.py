#!/usr/bin/env python3
"""Render private ByNet host artifacts; never install, execute or apply them."""
import argparse
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys


SLOTS = 20
TABLE = "bynet_stage"
STATE = "/var/lib/bynet/state"
RUNTIME_CONFIG = "/var/lib/bynet/config/runtime.json"
INGRESS_CONFIG = "/var/lib/bynet-ingress/config.json"
# Kept literal for standalone rendering; the offline contract test checks runtime.DENIED.
DENIED_IPV4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
)
PRIVATE_IPV4 = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
FIELDS = frozenset((
    "release_dir", "state_dir", "runtime_config", "ingress_config", "bynet_uid",
    "ingress_uid", "listen_ipv4", "public_ipv4", "egress_interface", "data_port_start",
    "api_port_start", "open_slots", "admin_port", "memory_high_mb", "memory_max_mb",
))
SAFE_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")
MAX_PLAN_BYTES = 16384


class PlanError(ValueError):
    """Only fixed, non-sensitive diagnostic messages are used."""


def require(condition, message="Invalid operator plan."):
    if not condition:
        raise PlanError(message)


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def validate_plan(value):
    """Validate values without looking up accounts, interfaces, code or configs."""
    require(type(value) is dict and value.keys() == FIELDS, "Plan fields do not match the schema.")
    p = value.copy()
    require(isinstance(p["release_dir"], str) and re.fullmatch(
        r"/opt/bynet/releases/[A-Za-z0-9][A-Za-z0-9_-]{0,63}", p["release_dir"]) is not None,
        "Invalid release directory.")
    require(p["state_dir"] == STATE and p["runtime_config"] == RUNTIME_CONFIG
            and p["ingress_config"] == INGRESS_CONFIG, "Invalid fixed configuration paths.")
    require(all(integer(p[k], 100, 4294967294) for k in ("bynet_uid", "ingress_uid"))
            and p["bynet_uid"] != p["ingress_uid"], "Invalid dedicated UIDs.")
    # Exclude conventional nobody and the invalid 16-bit UID; neither is dedicated.
    require(all(p[k] not in (65534, 65535) for k in ("bynet_uid", "ingress_uid")), "Invalid dedicated UIDs.")
    for key in ("listen_ipv4", "public_ipv4"):
        require(type(p[key]) is str, "Invalid IPv4 address.")
        try:
            address = ipaddress.IPv4Address(p[key])
        except ipaddress.AddressValueError:
            raise PlanError("Invalid IPv4 address.") from None
        require(str(address) == p[key], "Invalid IPv4 address.")
        if key == "listen_ipv4":
            networks = [n for n in PRIVATE_IPV4 if address in n]
            require(bool(networks) and address not in (networks[0].network_address,
                                                       networks[0].broadcast_address),
                    "Listen address must be RFC1918 unicast.")
        else:
            require(address.is_global and not address.is_multicast and not address.is_reserved
                    and not any(address in ipaddress.IPv4Network(n) for n in DENIED_IPV4),
                    "Public address must be global unicast.")
    require(type(p["egress_interface"]) is str and re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_.-]{0,14}", p["egress_interface"]) is not None
        and p["egress_interface"] != "lo", "Invalid egress interface.")
    require(all(integer(p[k], 1024, 65536 - SLOTS) for k in ("data_port_start", "api_port_start"))
            and integer(p["admin_port"], 1024, 65535), "Invalid listener ports.")
    data = set(range(p["data_port_start"], p["data_port_start"] + SLOTS))
    api = set(range(p["api_port_start"], p["api_port_start"] + SLOTS))
    require(not data & api and p["admin_port"] not in data | api, "Listener ports overlap.")
    require(18444 not in data | api | {p["admin_port"]}, "Listener ports include a protected port.")
    slots = p["open_slots"]
    require(type(slots) is list and 1 <= len(slots) <= SLOTS
            and all(integer(s, 0, SLOTS - 1) for s in slots)
            and len(set(slots)) == len(slots), "Invalid open slots.")
    p["open_slots"] = sorted(slots)
    require(all(integer(p[k], 128, 1024) for k in ("memory_high_mb", "memory_max_mb"))
            and p["memory_high_mb"] < p["memory_max_mb"], "Invalid memory budget.")
    return p


def safe_staging_path(value):
    """Only explicit canonical paths in private staging trees, never system paths."""
    require(type(value) is str and len(value) <= 4096 and value.startswith("/"),
            "An absolute staging path is required.")
    parts = value.split("/")[1:]
    require(all(SAFE_COMPONENT.fullmatch(part) for part in parts), "Unsafe staging path.")
    path = Path(value)
    require(any(path.is_relative_to(base) and path != Path(base)
                for base in ("/home", "/root", "/tmp", "/var/tmp")), "Use a private staging tree.")
    return path


@contextmanager
def private_parent(path):
    """Walk using directory FDs: no symlinks, no untrusted writable ancestors."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parent.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            mode = stat.S_IMODE(info.st_mode)
            require(info.st_uid in (0, os.geteuid())
                    and (not mode & 0o022 or (info.st_uid == 0 and mode & stat.S_ISVTX)),
                    "Unsafe staging ancestor.")
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "Staging parent must be owner-only mode 0700.")
        yield fd
    finally:
        os.close(fd)


def read_plan(value):
    path = safe_staging_path(value)
    with private_parent(path) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_nlink == 1,
                    "Plan must be an owner-only regular file.")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_PLAN_BYTES + 1)
        finally:
            os.close(fd)
    require(len(raw) <= MAX_PLAN_BYTES, "Plan exceeds size limit.")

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


def nft_rules(p):
    data = f'{p["data_port_start"]}-{p["data_port_start"] + SLOTS - 1}'
    api = f'{p["api_port_start"]}-{p["api_port_start"] + SLOTS - 1}'
    opened = ", ".join(str(p["data_port_start"] + s) for s in p["open_slots"])
    uid, relay = p["bynet_uid"], p["ingress_uid"]
    iface, listen, public = p["egress_interface"], p["listen_ipv4"], p["public_ipv4"]
    lines = [
        "# Private operator artifact. One atomic batch; refuse any pre-existing table.",
        f"create table inet {TABLE}",
        f"add set inet {TABLE} denied_ipv4 {{ type ipv4_addr; flags interval; elements = {{ {', '.join(DENIED_IPV4)} }}; }}",
        f"add set inet {TABLE} open_data {{ type inet_service; elements = {{ {opened} }}; }}",
        f"add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}",
        f"add chain inet {TABLE} output {{ type filter hook output priority -10; policy accept; }}",
        f"add chain inet {TABLE} bynet_output",
        f"add chain inet {TABLE} ingress_output",
    ]

    def rule(chain, expression):
        lines.append(f"add rule inet {TABLE} {chain} {expression}")

    # Output UID checks guard loopback before input accepts it, including old flows.
    rule("input", f'iifname "lo" ip daddr 127.0.0.1 tcp dport {{ {data}, {api}, {p["admin_port"]} }} accept')
    rule("input", f'iifname "{iface}" ip daddr {listen} tcp dport @open_data ct state {{ new, established }} accept')
    for protocol in ("tcp", "udp"):
        rule("input", f'{protocol} dport {{ {data}, {api}, {p["admin_port"]} }} ct direction original drop')
    rule("output", f'oifname "lo" ip daddr 127.0.0.1 tcp dport {api} meta skuid != {uid} drop')
    rule("output", f'oifname "lo" ip daddr 127.0.0.1 tcp dport {data} meta skuid != {{ {uid}, {relay} }} drop')
    rule("output", f"meta skuid {relay} jump ingress_output")
    rule("output", f"meta skuid {uid} jump bynet_output")

    rule("ingress_output", "meta nfproto ipv6 reject with icmpx type admin-prohibited")
    rule("ingress_output", 'oifname "lo" ip daddr 127.0.0.1 tcp dport @open_data ct state { new, established } accept')
    rule("ingress_output", f'oifname "{iface}" ip saddr {listen} tcp sport @open_data ct direction reply ct state established accept')
    rule("ingress_output", "reject with icmpx type admin-prohibited")

    rule("bynet_output", "meta nfproto ipv6 reject with icmpx type admin-prohibited")
    rule("bynet_output", f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {{ {data}, {api}, {p["admin_port"]} }} ct direction reply ct state established accept')
    rule("bynet_output", f'oifname "lo" ip daddr 127.0.0.1 tcp dport {api} ct state {{ new, established }} accept')
    rule("bynet_output", 'oifname "lo" ip daddr 127.0.0.1 tcp dport @open_data ct state { new, established } accept')
    rule("bynet_output", "ip daddr @denied_ipv4 reject with icmpx type admin-prohibited")
    rule("bynet_output", f"ip daddr {public} reject with icmpx type admin-prohibited")
    rule("bynet_output", f'meta nfproto ipv4 oifname "{iface}" ct state {{ new, established }} accept')
    rule("bynet_output", "reject with icmpx type admin-prohibited")
    return "\n".join(lines) + "\n"


def app_unit(p, name, command, *, ingress=False):
    identity = "bynet-ingress" if ingress else "bynet"
    runtime_dependency = " bynet-runtime.service" if ingress else ""
    upholds = "Upholds=bynet-ingress.service\n" if name == "runtime" else ""
    uid = p["ingress_uid" if ingress else "bynet_uid"]
    access = ("InaccessiblePaths=/var/lib/bynet\n" if ingress else
              f"ReadWritePaths={STATE}\nInaccessiblePaths=/var/lib/bynet-ingress\n")
    return f"""[Unit]
Description=ByNet isolated {name}
Wants=network-online.target
After=network-online.target bynet-firewall.service{runtime_dependency}
Requires=bynet-firewall.service{runtime_dependency}
BindsTo=bynet-firewall.service{runtime_dependency}
{upholds}
[Service]
Type=simple
User={identity}
Group={identity}
Slice=bynet.slice
WorkingDirectory={p['release_dir']}
ExecStartPre=/usr/bin/python3 -c 'import os,sys;sys.exit(os.getuid()!={uid})'
ExecStart=/usr/bin/python3 {p['release_dir']}/scripts/{command}
Restart=on-failure
RestartSec=5s
UMask=0077
Environment=GOMAXPROCS=2
Environment=PYTHONDONTWRITEBYTECODE=1
NoNewPrivileges=yes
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
{access}KillMode={'mixed' if name == 'runtime' else 'control-group'}
TimeoutStopSec={'60s' if name == 'runtime' else '20s'}
TasksMax=512
StandardOutput=null
StandardError={'journal' if name in ('runtime', 'ingress') else 'null'}

[Install]
WantedBy=multi-user.target
"""


def render(plan):
    """Return deterministic text artifacts; no I/O or runtime imports."""
    p = validate_plan(plan)
    bundle = p["release_dir"] + "/host"
    firewall = f"""[Unit]
Description=ByNet isolated firewall table
Wants=network-online.target
After=network-online.target
Before=bynet-api.service bynet-runtime.service bynet-ingress.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=root
Group=root
Slice=bynet.slice
ExecStartPre=/usr/sbin/nft -c -f {bundle}/bynet.nft
ExecStart=/usr/sbin/nft -f {bundle}/bynet.nft
ExecStop=/usr/sbin/nft -f {bundle}/bynet-stop.nft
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
    return {
        "bynet.slice": f"""[Unit]
Description=ByNet isolated resource budget

[Slice]
MemoryAccounting=yes
MemoryHigh={p['memory_high_mb']}M
MemoryMax={p['memory_max_mb']}M
TasksAccounting=yes
TasksMax=512
""",
        "bynet-api.service": app_unit(p, "API", f"bynet_admin.py --state {STATE} serve --port {p['admin_port']} --config {RUNTIME_CONFIG}"),
        "bynet-runtime.service": app_unit(p, "runtime", f"bynet_admin.py --state {STATE} runtime --config {RUNTIME_CONFIG}"),
        "bynet-ingress.service": app_unit(p, "ingress", f"bynet_ingress.py --config {INGRESS_CONFIG}", ingress=True),
        "bynet-firewall.service": firewall,
        "bynet.nft": nft_rules(p),
        "bynet-stop.nft": f"# Idempotent deletion; requires nft support for destroy table.\ndestroy table inet {TABLE}\n",
        "ROLLBACK.txt": """Operator-only rollback; this file is not executable.
Stop bynet-runtime.service, bynet-ingress.service and bynet-api.service in one\nsystemctl transaction so the runtime cannot uphold ingress during teardown.
Verify all three are inactive and their cgroups contain no surviving processes.
Then stop bynet-firewall.service; its ExecStop destroys only inet bynet_stage.
After a failed/incomplete firewall stop, first verify all three app cgroups are
empty, then use /usr/sbin/nft -f with this bundle's bynet-stop.nft only.
Never delete the table while a ByNet process remains alive. Do not flush a ruleset.
Disable only these three app services if they were enabled for this stage.
Keep private state, configs and release files for operator inspection/rollback.
Do not delete users, alter router mappings, global nft configuration or sysctl.
Verify the pre-recorded management access and existing home services separately.
For an upgrade, stop all three apps and the firewall first, verify the table is
absent, review the new private artifacts, then start the new stage explicitly.
An existing table is a hard startup failure, never an automatic replacement.
""",
    }


def write_bundle(value, artifacts):
    path = safe_staging_path(value)
    with private_parent(path) as parent:
        # A failed write leaves a private incomplete directory for review; never overwrite it.
        os.mkdir(path.name, 0o700, dir_fd=parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            os.fchmod(fd, 0o700)
            for name, contents in artifacts.items():
                out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                              0o600, dir_fd=fd)
                with os.fdopen(out, "w", encoding="utf-8", newline="\n") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(contents)
                    stream.flush()
                    os.fsync(stream.fileno())
            os.fsync(fd)
        finally:
            os.close(fd)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid command arguments. Use --help.\n")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--plan", required=True, help="Absolute owner-only JSON plan in a private staging directory.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Validate only; print sanitized counts and readiness.")
    mode.add_argument("--output", help="Absolute NEW artifact directory in a private staging directory.")
    args = parser.parse_args(argv)
    try:
        plan = read_plan(args.plan)
        artifacts = render(plan)
        if not args.dry_run:
            write_bundle(args.output, artifacts)
        print(json.dumps({"dry_run": args.dry_run, "plan_valid": True, "artifact_count": len(artifacts),
                          "open_slot_count": len(plan["open_slots"]), "artifacts_written": not args.dry_run,
                          "host_readiness_verified": False}, sort_keys=True))
        return 0
    except (OSError, ValueError, UnicodeError, RecursionError):
        print('{"error":"Cannot validate or render private host artifacts."}', file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
