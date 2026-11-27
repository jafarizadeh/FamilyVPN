#!/usr/bin/env python3
"""Read-only private-stage policy audit on the dedicated Pi.

No deployment, firewall modification, automatic restart, or credential output.
A PASS is a point-in-time observation, not continuous fail-closed enforcement.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

if __package__:
    from .private_stage import BLOCKED, PORT, TABLE, STAGE_USER, stage_account, validate_network
else:
    from private_stage import BLOCKED, PORT, TABLE, STAGE_USER, stage_account, validate_network


class AuditError(RuntimeError):
    """Messages contain fixed check names only."""


def require(condition, message):
    if not condition:
        raise AuditError(message)


def network_set(items):
    networks = []
    require(isinstance(items, list) and len(items) <= 64, "invalid IPv4 set")
    for item in items:
        if isinstance(item, str):
            value = item
        else:
            require(isinstance(item, dict) and set(item) == {"prefix"}, "invalid IPv4 set member")
            p = item["prefix"]
            require(isinstance(p, dict) and set(p) == {"addr", "len"}
                    and type(p["len"]) is int, "invalid prefix")
            value = f'{p["addr"]}/{p["len"]}'
        try:
            networks.append(ipaddress.IPv4Network(value, strict=True))
        except (ValueError, TypeError):
            raise AuditError("invalid IPv4 network") from None
    return tuple(str(n) for n in ipaddress.collapse_addresses(networks))


def expected_deny(wan):
    require(isinstance(wan, ipaddress.IPv4Address) and wan.is_global
            and not wan.is_multicast, "invalid current WAN observation")
    return network_set(list(BLOCKED) + [str(wan)])


def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def payload(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def meta(key):
    return {"meta": {"key": key}}


def ct(key):
    return {"ct": {"key": key}}


def expected_rules(addr, lan, uid, wan):
    require(type(uid) is int and uid > 0, "invalid service UID")
    addr, lan = validate_network(str(addr), str(lan), "eth0")
    dst = [match(payload("tcp", "dport"), PORT),
           match(payload("ip", "daddr"), str(addr))]
    src = match(payload("ip", "saddr"), {"prefix": {"addr": str(lan.network_address), "len": lan.prefixlen}})
    user = match(meta("skuid"), uid)
    accept = {"accept": None}
    counter = {"counter": None}
    reject4 = {"reject": {"type": "icmp", "expr": "port-unreachable"}}
    reject6 = {"reject": {"type": "icmpv6", "expr": "port-unreachable"}}
    return {
        "input": [
            dst + [match(meta("iifname"), "lo"), accept],
            dst + [match(meta("iifname"), "eth0"), src, accept],
            dst + [counter, reject4],
        ],
        "output": [
            [user, match(ct("direction"), "reply"),
             match(ct("state"), ["established", "related"], "in"), accept],
            [user, match(payload("ip", "daddr"), {"set": list(expected_deny(wan))}), counter, reject4],
            [user, match(meta("nfproto"), "ipv6"), counter, reject6],
        ],
    }


def normalize_rule(expr):
    """Normalize only the known inline IPv4 set; do not ignore other expressions."""
    require(isinstance(expr, list), "invalid rule expressions")
    out = []
    for item in expr:
        if isinstance(item, dict) and set(item) == {"match"}:
            m = item["match"]
            if (isinstance(m, dict) and set(m) == {"op", "left", "right"}
                    and m["left"] == payload("ip", "daddr")
                    and isinstance(m["right"], dict) and set(m["right"]) == {"set"}):
                item = match(m["left"], {"set": list(network_set(m["right"]["set"]))}, m["op"])
        out.append(item)
    return out


def check_nft(data, addr, lan, uid, wan):
    expected = expected_rules(addr, lan, uid, wan)
    require(isinstance(data, dict) and set(data) == {"nftables"} and isinstance(data["nftables"], list),
            "unexpected nftables response")
    base = {"family": "inet", "table": TABLE}
    table_seen = False
    metadata_seen = False
    chains = set()
    rules = {"input": [], "output": []}
    for entry in data["nftables"]:
        require(isinstance(entry, dict) and len(entry) == 1, "unexpected nftables entry")
        kind, body = next(iter(entry.items()))
        require(isinstance(body, dict), "unexpected nftables object")
        if kind == "metainfo":
            require(not metadata_seen and type(body.get("json_schema_version")) is int
                    and body["json_schema_version"] == 1, "unsupported nftables schema")
            metadata_seen = True
            continue
        # Runtime handles are not policy semantics; every other field is checked.
        body = {k: v for k, v in body.items() if k != "handle"}
        if kind == "table":
            require(not table_seen and body == {"family": "inet", "name": TABLE}, "unexpected stage table")
            table_seen = True
        elif kind == "chain":
            name = body.get("name")
            require(name in rules and name not in chains
                    and body == {**base, "name": name, "type": "filter", "hook": name,
                                 "prio": -5, "policy": "accept"}, "unexpected stage chain")
            chains.add(name)
        elif kind == "rule":
            name = body.get("chain")
            require(name in rules and set(body) == {"family", "table", "chain", "expr"}
                    and body["family"] == "inet" and body["table"] == TABLE, "unexpected stage rule")
            rules[name].append(normalize_rule(body["expr"]))
        else:
            raise AuditError("unexpected nftables object type")
    require(table_seen and metadata_seen and chains == set(rules), "stage table or chain missing")
    require(json.dumps(rules, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "active firewall rules differ from expected policy")


def check_config(config, addr, wan):
    """Inspect relevant isolation and listener fields, not client credentials."""
    try:
        inbound = config["inbounds"]
        routing = config["routing"]
        require(len(inbound) == 1 and inbound[0]["listen"] == str(addr)
                and inbound[0]["port"] == PORT and inbound[0]["protocol"] == "vless"
                and inbound[0]["streamSettings"]["security"] == "tls",
                "unexpected stage listener")
        require(routing["domainStrategy"] == "IPOnDemand" and len(routing["rules"]) == 1,
                "unexpected proxy routing")
        rule = routing["rules"][0]
        require(set(rule) == {"type", "ip", "outboundTag"} and rule["type"] == "field"
                and rule["outboundTag"] == "blocked" and isinstance(rule["ip"], list)
                and rule["ip"].count("::/0") == 1, "unexpected proxy deny rule")
        require(network_set([n for n in rule["ip"] if n != "::/0"]) == expected_deny(wan),
                "proxy WAN or private deny set differs")
        out = config["outbounds"]
        require(len(out) == 2 and out[0]["tag"] == "direct" and out[0]["protocol"] == "freedom"
                and out[0]["streamSettings"]["sockopt"]["domainStrategy"] == "ForceIPv4"
                and out[1]["tag"] == "blocked" and out[1]["protocol"] == "blackhole",
                "unexpected proxy outbound")
        require(config["dns"] == {"servers": ["1.1.1.1", "1.0.0.1"], "queryStrategy": "UseIPv4"},
                "unexpected server DNS settings")
    except (KeyError, TypeError, IndexError, AttributeError):
        raise AuditError("invalid stage config structure") from None


def parse_wan(trace):
    found = [line[3:] for line in trace.splitlines() if line.startswith("ip=")]
    require(len(found) == 1, "missing or ambiguous WAN observation")
    try:
        wan = ipaddress.IPv4Address(found[0])
    except ValueError:
        raise AuditError("invalid WAN observation") from None
    expected_deny(wan)
    return wan


def command(*args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=15)
    require(p.returncode == 0, "required read-only command failed")
    return p.stdout


def protected_json(path):
    # A read-only check, not protection against an adversarial root user.
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == 0o640 and info.st_size <= 65536,
            "unexpected protected config metadata")
    return json.loads(path.read_text(encoding="utf-8"))


def audit(addr, lan, *, require_stage_active=True):
    require(os.geteuid() == 0, "root required on dedicated Pi")
    account = stage_account()
    identity = command("systemctl", "show", "familyvpn-stage.service", "-p", "User", "-p", "Group")
    require(set(identity.splitlines()) == {"User=" + STAGE_USER, "Group=" + STAGE_USER},
            "unexpected service identity")
    if require_stage_active:
        command("systemctl", "is-active", "familyvpn-stage.service")
        pid = int(command("systemctl", "show", "familyvpn-stage.service", "-p", "MainPID", "--value").strip())
        require(pid > 0, "missing stage PID")
        status = Path(f"/proc/{pid}/status").read_text()
        ids = {k: v.split() for k, sep, v in (line.partition(":") for line in status.splitlines())
               if sep and k in ("Uid", "Gid")}
        require(ids == {"Uid": [str(account.pw_uid)] * 4, "Gid": [str(account.pw_gid)] * 4},
                "stage process credentials differ")
    command("systemctl", "is-active", "familyvpn-stage-firewall.service")
    wan = parse_wan(command("curl", "--noproxy", "*", "--interface", "eth0", "-4",
                            "-fsS", "--max-time", "10", "https://www.cloudflare.com/cdn-cgi/trace"))
    config = protected_json(Path("/etc/familyvpn-stage/config.json"))
    check_config(config, addr, wan)
    data = json.loads(command("nft", "-j", "-s", "list", "table", "inet", TABLE))
    check_nft(data, addr, lan, account.pw_uid, wan)
    print("ACTIVE_STAGE_POLICY_AND_CURRENT_WAN: PASS")
    print("Point-in-time audit only; no continuous enforcement or mobile acceptance.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", required=True)
    parser.add_argument("--lan", required=True)
    try:
        a = parser.parse_args(argv)
        addr, lan = validate_network(a.listen, a.lan, "eth0")
        audit(addr, lan)
        return 0
    except (RuntimeError, ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        # Suppress raw process/config data, operational IPs and credentials.
        print("ACTIVE_STAGE_POLICY_AND_CURRENT_WAN: FAIL", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
