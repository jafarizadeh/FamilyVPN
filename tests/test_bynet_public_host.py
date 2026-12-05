"""Synthetic public-host policy/unit/file contracts; no sockets or host commands."""
import configparser
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts import bynet_host_bundle as base
from scripts import bynet_public_host as host
from test_bynet_host_bundle import plan as existing_plan


ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_BINARY = b"synthetic reviewed caddy fixture"


def plan():
    return {
        "release_dir": "/opt/bynet/releases/offline_test-1",
        "gateway_binary": "/opt/bynet-public/releases/caddy-v2.11.9-arm64/caddy",
        "gateway_sha512": hashlib.sha512(SYNTHETIC_BINARY).hexdigest(),
        "bynet_uid": 2101, "ingress_uid": 2102, "gateway_uid": 2103,
        "listen_ipv4": "192.168.50.10", "egress_interface": "eth0",
        "public_host": "vpn.example.com", "data_port_start": 22000, "api_port_start": 23000,
    }


def unit(text):
    result = configparser.ConfigParser(interpolation=None, strict=False)
    result.optionxform = str
    result.read_string(text)
    return result


class Policy:
    """Interpret only the generated nft predicate subset; not nft/kernel validation."""
    def __init__(self, text):
        lines = [line for line in text.splitlines() if not line.startswith("#")]
        first = re.fullmatch(r"create table inet (\w+)", lines.pop(0))
        assert first
        self.table, self.chains, self.sets, self.priority = first[1], {}, {}, {}
        for line in lines:
            prefix = "inet " + self.table + " "
            match = re.fullmatch(r"add set " + prefix + r"(\w+) \{ type (ipv4_addr|inet_service); (?:flags interval; )?elements = \{ (.+) \}; \}", line)
            if match:
                self.sets[match[1]] = match[3].split(", ")
                continue
            match = re.fullmatch(r"add chain " + prefix + r"(\w+)(?: \{ type filter hook (input|output) priority (-?\d+); policy accept; \})?", line)
            if match:
                self.chains[match[1]] = []
                if match[2]:
                    assert match[1] == match[2]
                    self.priority[match[2]] = int(match[3])
                continue
            match = re.fullmatch(r"add rule " + prefix + r"(\w+) (.+)", line)
            assert match, "Unexpected nft statement"
            expr = match[2].split(" comment ", 1)[0]
            # Model the small bitmask subset used for SYN-ACK provenance.
            expr = expr.replace("tcp flags & (syn | ack) == (syn | ack)", "tcp_synack yes")
            expr = expr.replace("tcp flags & syn == 0", "tcp_syn no")
            tokens = re.findall(r'"[^"]*"|!=|[{},;]|[^\s{},;]+', expr)
            predicates = []
            while tokens[0] not in ("accept", "drop", "reject", "jump"):
                field = tokens.pop(0)
                if field in ("ip", "meta", "tcp", "udp", "ct"):
                    field += " " + tokens.pop(0)
                if field == "ct mark" and tokens[0] == "set":
                    tokens.insert(0, "ct mark")
                    break
                assert field in ("iifname", "oifname", "ip daddr", "ip saddr", "meta skuid",
                                 "meta nfproto", "tcp dport", "tcp sport", "udp dport", "udp sport",
                                 "ct state", "ct direction", "ct mark", "tcp_synack", "tcp_syn")
                negate = tokens[0] == "!="
                if negate:
                    tokens.pop(0)
                value = tokens.pop(0)
                if value == "{":
                    values = []
                    while tokens[0] != "}":
                        value = tokens.pop(0)
                        if value != ",":
                            values.append(value)
                    tokens.pop(0)
                else:
                    values = self.sets[value[1:]] if value.startswith("@") else [value.strip('"')]
                predicates.append((field, negate, values))
            assert tokens in (["accept"], ["drop"], ["reject", "with", "icmpx", "type", "admin-prohibited"]) or (
                len(tokens) == 2 and tokens[0] == "jump") or (
                len(tokens) == 4 and tokens[:2] == ["ct mark", "set"] and tokens[-1] == "accept")
            self.chains[match[1]].append((predicates, tokens))
        assert self.priority.keys() == {"input", "output"}

    def verdict(self, chain, packet):
        for predicates, action in self.chains[chain]:
            matched = True
            for field, negate, values in predicates:
                if field.startswith(("tcp ", "udp ")):
                    if packet["protocol"] != field.split()[0]:
                        matched = False
                        break
                    actual = packet[field.split()[1]]
                else:
                    actual = packet[field]
                if field == "meta skuid" and actual is None:
                    # Missing metadata cannot satisfy either UID comparison.
                    matched = False
                    break
                if field in ("ip daddr", "ip saddr"):
                    inside = any(ipaddress.ip_address(actual) in ipaddress.ip_network(v, strict=False) for v in values)
                elif field == "ct mark":
                    inside = actual in [int(v, 16) for v in values]
                elif type(actual) is int:
                    inside = any(int(v.split("-")[0]) <= actual <= int(v.split("-")[-1]) for v in values)
                else:
                    inside = actual in values
                if inside == negate:
                    matched = False
                    break
            if matched:
                if action[0] == "ct mark":
                    packet["ct mark"] = int(action[2], 16)
                    return "accept"
                return self.verdict(action[1], packet) if action[0] == "jump" else action[0]
        assert chain in self.priority, "Dedicated UID chains must fail closed"
        return "accept"


def packet(**changes):
    result = {
        "protocol": "tcp", "dport": 8789, "sport": 40000, "iifname": "lo", "oifname": "lo",
        "ip daddr": "127.0.0.1", "ip saddr": "127.0.0.1",
        "meta skuid": 2103, "meta nfproto": "ipv4", "ct state": "new", "ct direction": "original",
        "ct mark": 0, "tcp_synack": "no", "tcp_syn": "no",
    }
    result.update(changes)
    return result


def combined(hook, value, *policies):
    for policy in sorted(policies, key=lambda p: p.priority[hook]):
        verdict = policy.verdict(hook, value)
        if verdict != "accept":
            return verdict
    return "accept"


class ValidationTests(unittest.TestCase):
    def test_exact_schema_pure_deterministic_output_and_no_host_operations(self):
        value = plan()
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network")), \
                mock.patch.object(subprocess, "run", side_effect=AssertionError("process")), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("process")), \
                mock.patch("builtins.open", side_effect=AssertionError("filesystem")):
            rendered = host.render(value)
            self.assertEqual(rendered, host.render(value))
        self.assertEqual(value, plan())
        self.assertEqual(len(rendered), 8)
        for invalid in (None, [], {}, dict(value, credential="synthetic-secret")):
            with self.assertRaises(host.PlanError):
                host.render(invalid)
        for name in value:
            missing = value.copy()
            del missing[name]
            with self.assertRaises(host.PlanError):
                host.render(missing)

    def test_string_injection_and_noncanonical_release_paths_are_rejected(self):
        for name, value in plan().items():
            if isinstance(value, str):
                for suffix in ("\nExecStart=/bin/sh", '"', "%n", "$(id)", "`id`", "\\", "\r", "\x00", " ", "/../x"):
                    with self.subTest(field=name), self.assertRaises(host.PlanError):
                        host.render(dict(plan(), **{name: value + suffix}))
        for path in ("/tmp/release", "/opt/bynet/releases/..", "/opt/bynet/releases/x/y",
                     "/opt/bynet/releases/", "/opt/bynet/releases/" + "a" * 65):
            with self.assertRaises(host.PlanError):
                host.render(dict(plan(), release_dir=path))

    def test_binary_release_hash_and_uid_identity_are_strict(self):
        for binary in ("/usr/bin/caddy", "/opt/bynet-public/releases/current/caddy",
                       "/opt/bynet-public/releases/caddy-v2.11.8-arm64/caddy",
                       "/opt/bynet-public/releases/caddy-v3.0.0-arm64/caddy",
                       "/opt/bynet-public/releases/caddy-v02.11.9-arm64/caddy",
                       "/opt/bynet-public/releases/caddy-v2.11.9-other/caddy"):
            with self.assertRaises(host.PlanError):
                host.render(dict(plan(), gateway_binary=binary))
        for digest in ("a" * 127, "a" * 129, "A" * 128, "g" * 128, None):
            with self.assertRaises(host.PlanError):
                host.render(dict(plan(), gateway_sha512=digest))
        for name in ("bynet_uid", "ingress_uid", "gateway_uid"):
            for value in (0, 99, 65534, 65535, 4294967295, True, 2103.0, "2103"):
                with self.assertRaises(host.PlanError):
                    host.render(dict(plan(), **{name: value}))
        for value in (2101, 2102):
            with self.assertRaises(host.PlanError):
                host.render(dict(plan(), gateway_uid=value))

    def test_network_identity_and_port_allocations_are_validated_without_lookups(self):
        for address in ("127.0.0.1", "0.0.0.0", "192.0.2.1", "10.0.0.0", "10.255.255.255",
                        "::1", "192.168.050.10", "vpn.example.com"):
            with self.assertRaises(host.PlanError):
                host.render(dict(plan(), listen_ipv4=address))
        for interface in ("lo", "-eth0", "a" * 16, "eth0:0", "", None):
            with self.assertRaises(host.PlanError):
                host.render(dict(plan(), egress_interface=interface))
        for name in ("VPN.example.com", "vpn.example.com.", "127.0.0.1", "https://vpn.example.com", "*.example.com"):
            with self.assertRaises(host.PlanError):
                host.render(dict(plan(), public_host=name))
        for key in ("data_port_start", "api_port_start"):
            for value in (1023, 65517, True, "22000", 8424, 8443, 8769, 8789, 18425, 18444):
                with self.assertRaises(host.PlanError):
                    host.render(dict(plan(), **{key: value}))
        with self.assertRaises(host.PlanError):
            host.render(dict(plan(), api_port_start=22019))
        host.render(dict(plan(), data_port_start=65516, api_port_start=1024))


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.artifacts = host.render(plan())

    def test_customer_backend_and_gateway_commands_capabilities_and_private_paths(self):
        backend = unit(self.artifacts["bynet-public-api.service"])
        gateway = unit(self.artifacts["bynet-public-gateway.service"])
        expected = ["/usr/bin/python3", plan()["release_dir"] + "/scripts/bynet_admin.py",
                    "--state", base.STATE, "serve-public", "--port", "8789", "--config", base.RUNTIME_CONFIG]
        self.assertEqual(shlex.split(backend["Service"]["ExecStart"]), expected)
        self.assertNotIn("--runtime", backend["Service"]["ExecStart"])
        self.assertEqual(shlex.split(gateway["Service"]["ExecStart"]), [
            plan()["gateway_binary"], "run", "--config", host.CONFIG,
        ])
        for current, identity, writable, inaccessible in (
            (backend, "bynet", base.STATE, "/var/lib/bynet-public"),
            (gateway, "bynet-public", host.STORAGE, "/var/lib/bynet"),
        ):
            service = current["Service"]
            self.assertEqual(service["User"], identity)
            self.assertEqual(service["Group"], identity)
            self.assertEqual(service["CapabilityBoundingSet"], "")
            self.assertEqual(service["AmbientCapabilities"], "")
            self.assertEqual(service["NoNewPrivileges"], "yes")
            self.assertEqual(service["ProtectSystem"], "strict")
            self.assertEqual(service["ReadWritePaths"], writable)
            self.assertIn(inaccessible, service["InaccessiblePaths"].split())
            self.assertEqual(service["LimitCORE"], "0")
            self.assertEqual(service["StandardOutput"], "null")
            self.assertEqual(service["StandardError"], "null")
            self.assertEqual(service["Slice"], "bynet.slice")
            self.assertEqual(service["KillMode"], "control-group")
        self.assertIn("-/var/lib/bynet-public-tls", gateway["Service"]["InaccessiblePaths"].split())
        backend_hidden = {path.lstrip("-") for path in backend["Service"]["InaccessiblePaths"].split()}
        self.assertNotIn("/var/lib/bynet-public-tls", backend_hidden)
        self.assertIn("/var/lib/bynet-gateway-tls", backend["Service"]["InaccessiblePaths"].split())
        self.assertNotIn("XDG_", self.artifacts["bynet-public-api.service"])

    def test_services_are_ordered_and_bound_to_both_firewalls_and_backend_recovery(self):
        backend = unit(self.artifacts["bynet-public-api.service"])
        gateway = unit(self.artifacts["bynet-public-gateway.service"])
        firewall = unit(self.artifacts["bynet-public-firewall.service"])
        for current in (backend, gateway):
            for field in ("After", "Requires", "BindsTo"):
                names = current["Unit"][field].split()
                self.assertIn("bynet-firewall.service", names)
                self.assertIn("bynet-public-firewall.service", names)
        self.assertEqual(backend["Unit"]["Upholds"], "bynet-public-gateway.service")
        for field in ("After", "Requires", "BindsTo"):
            self.assertIn("bynet-public-api.service", gateway["Unit"][field].split())
        self.assertEqual(firewall["Unit"]["BindsTo"], "bynet-firewall.service")
        self.assertEqual(firewall["Service"]["CapabilityBoundingSet"], "CAP_NET_ADMIN")
        self.assertEqual(firewall["Service"]["RestrictAddressFamilies"], "AF_UNIX AF_NETLINK")
        self.assertEqual(firewall["Service"]["ExecStart"], "/usr/sbin/nft -f " +
                         plan()["release_dir"] + "/host-public/bynet-public.nft")
        self.assertEqual(self.artifacts["bynet-public-stop.nft"].splitlines()[-1],
                         "destroy table inet bynet_public_stage")
        self.assertNotIn("bynet_stage", self.artifacts["bynet-public-stop.nft"])

    def test_fixed_caddy_contract_private_tls_and_no_admin_or_automatic_issuance(self):
        config = json.loads(self.artifacts["gateway.json"])
        self.assertEqual(config["admin"], {"disabled": True, "config": {"persist": False}})
        self.assertEqual(config["storage"]["root"], host.STORAGE)
        self.assertEqual(config["apps"]["tls"], {"certificates": {"load_files": [{
            "certificate": "/var/lib/bynet-gateway-tls/current/fullchain.pem",
            "key": "/var/lib/bynet-gateway-tls/current/privkey.pem",
        }]}})
        current = config["apps"]["http"]["servers"]["bynet_public"]
        self.assertEqual(current["listen"], [plan()["listen_ipv4"] + ":8443"])
        self.assertEqual(current["automatic_https"], {"disable": True})
        self.assertEqual(current["routes"][1]["match"][0]["not"][0]["vars"],
                         {"{http.request.hostport}": ["vpn.example.com"]})
        proxies = [handler for route in current["routes"] for handler in route["handle"]
                   if handler["handler"] == "reverse_proxy"]
        self.assertEqual(len(proxies), 1)
        proxy = proxies[0]
        self.assertEqual(proxy["upstreams"], [{"dial": "127.0.0.1:8789"}])
        self.assertNotIn("pki", config["apps"])

    def test_gateway_uid_and_binary_digest_preflight_fail_closed_on_synthetic_inputs(self):
        checks = [line.split("=", 1)[1] for line in self.artifacts["bynet-public-gateway.service"].splitlines()
                  if line.startswith("ExecStartPre=")]
        self.assertEqual(len(checks), 2)
        uid_code = shlex.split(checks[0])
        self.assertEqual(uid_code[:2], ["/usr/bin/python3", "-c"])
        for uid, expected in ((2103, 0), (2101, 1)):
            with mock.patch.object(os, "getuid", return_value=uid), self.assertRaises(SystemExit) as caught:
                exec(compile(uid_code[2], "<synthetic-uid-preflight>", "exec"), {})
            self.assertEqual(caught.exception.code, expected)
        digest_code = shlex.split(checks[1])
        self.assertEqual(digest_code[:2], ["/usr/bin/python3", "-c"])
        for data, expected in ((SYNTHETIC_BINARY, 0), (b"tampered synthetic binary", 1)):
            with mock.patch("builtins.open", return_value=io.BytesIO(data)) as opened, \
                    self.assertRaises(SystemExit) as caught:
                exec(compile(digest_code[2], "<synthetic-digest-preflight>", "exec"), {})
            self.assertEqual(caught.exception.code, expected)
            opened.assert_called_once_with(plan()["gateway_binary"], "rb")

    def test_compatibility_is_explicit_text_only_with_exact_narrow_rule_and_handle_rollback(self):
        apply = self.artifacts["bynet-public.nft"]
        self.assertNotIn("add rule inet bynet_stage", apply)
        self.assertNotIn("insert rule", apply)
        note = self.artifacts["BYNET_STAGE_PREREQUISITE.txt"]
        self.assertIn(host.compatibility_rule(plan()), note)
        self.assertIn("BEFORE the ip daddr @denied_ipv4 reject", note)
        self.assertIn("persistent", note)
        rollback = self.artifacts["ROLLBACK.txt"]
        self.assertIn("handles can change or be reused", rollback)
        self.assertIn("Never flush, destroy or replace bynet_stage", rollback)
        self.assertIn("both app cgroups are empty", rollback)


class PacketPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy(host.render(plan())["bynet-public.nft"])

    def test_customer_backend_is_gateway_only_and_requires_original_loopback_flow(self):
        for state in ("new", "established"):
            self.assertEqual(self.policy.verdict("output", packet(**{"ct state": state})), "accept")
            for uid in (0, 2101, 2102, 2200):
                self.assertEqual(self.policy.verdict("output", packet(**{"ct state": state, "meta skuid": uid})), "drop")
        for changes in ({"dport": 8788}, {"dport": 22000}, {"dport": 23000},
                        {"ct direction": "reply"}, {"ip saddr": "192.168.50.10"}):
            self.assertIn(self.policy.verdict("output", packet(**changes)), ("drop", "reject"))

    def test_only_expected_backend_uid_can_complete_a_loopback_reply(self):
        reply = packet(**{"sport": 8789, "dport": 40000, "ct direction": "reply",
                          "ct state": "established", "meta skuid": plan()["bynet_uid"]})
        self.assertEqual(self.policy.verdict("output", reply), "accept")
        for uid in (0, 2102, 2103, 2200, None):
            self.assertEqual(self.policy.verdict("output", dict(reply, **{"meta skuid": uid})), "drop")
        self.assertEqual(self.policy.verdict("output", dict(reply, **{"ct state": "new"})), "drop")
        self.assertEqual(self.policy.verdict("output", packet(**{"meta skuid": None})), "drop")

    def test_gateway_cannot_start_lan_internet_dns_or_ipv6_traffic_even_if_established(self):
        for target in ("192.168.50.1", "10.0.0.1", "169.254.1.1", "192.0.2.10"):
            for state in ("new", "established"):
                for protocol, port in (("tcp", 443), ("udp", 53), ("tcp", 53), ("udp", 8443)):
                    value = packet(**{"ip daddr": target, "oifname": "eth0", "protocol": protocol,
                                      "dport": port, "ct state": state, "ip saddr": plan()["listen_ipv4"]})
                    self.assertEqual(self.policy.verdict("output", value), "reject")
        self.assertEqual(self.policy.verdict("output", packet(**{
            "meta nfproto": "ipv6", "ip saddr": "::1", "ip daddr": "::1",
        })), "reject")

    def test_only_exact_established_reply_direction_tls_packets_can_leave_gateway(self):
        for protocol in ("tcp", "udp"):
            value = packet(**{
                "protocol": protocol, "sport": 8443, "dport": 40000, "oifname": "eth0",
                "ip saddr": plan()["listen_ipv4"], "ip daddr": "192.0.2.10",
                "ct direction": "reply", "ct state": "established",
            })
            self.assertEqual(self.policy.verdict("output", value), "accept")
            for changes in ({"ct direction": "original"}, {"ct state": "new"},
                            {"oifname": "eth1"}, {"sport": 8444}, {"ip saddr": "192.168.50.11"}):
                self.assertEqual(self.policy.verdict("output", dict(value, **changes)), "reject")

    def test_public_listener_replies_require_gateway_socket_ownership(self):
        for protocol in ("tcp", "udp"):
            reply = packet(**{
                "protocol": protocol, "sport": 8443, "dport": 40000, "oifname": "eth0",
                "ip saddr": plan()["listen_ipv4"], "ip daddr": "192.0.2.10",
                "ct direction": "reply", "ct state": "established",
            })
            for uid in (0, plan()["bynet_uid"], plan()["ingress_uid"], 2200, None):
                other_owner = dict(reply, **{"meta skuid": uid})
                self.assertEqual(self.policy.verdict("output", other_owner), "drop")
                # Services may originate an upstream flow from the same numeric port.
                for changes in ({"ct direction": "original"}, {"sport": 8444},
                                {"oifname": "eth1"}, {"ip saddr": "192.168.50.11"}):
                    self.assertEqual(self.policy.verdict("output", dict(other_owner, **changes)), "accept")

    def test_tcp_continuation_needs_owner_proven_flow_and_never_admits_syn(self):
        handshake = packet(**{"sport": 8443, "oifname": "eth0",
                              "ip saddr": plan()["listen_ipv4"], "ip daddr": "192.0.2.10",
                              "ct direction": "reply", "ct state": "established",
                              "tcp_synack": "yes", "tcp_syn": "yes"})
        self.assertEqual(self.policy.verdict("output", handshake), "accept")
        self.assertEqual(handshake["ct mark"], int(host.GATEWAY_FLOW_MARK, 16))
        continuation = dict(handshake, **{"meta skuid": None, "tcp_synack": "no", "tcp_syn": "no"})
        self.assertEqual(self.policy.verdict("output", continuation), "accept")
        for changes in ({"ct mark": 0}, {"ct mark": 1}, {"tcp_syn": "yes"}, {"ct state": "new"},
                        {"ct state": "invalid"}, {"protocol": "udp"}):
            self.assertEqual(self.policy.verdict("output", dict(continuation, **changes)), "drop")
        for uid in (0, plan()["bynet_uid"], plan()["ingress_uid"], 2200):
            self.assertEqual(self.policy.verdict("output", dict(continuation, **{"meta skuid": uid})), "drop")
            foreign = dict(handshake, **{"meta skuid": uid, "ct mark": 0})
            self.assertEqual(self.policy.verdict("output", foreign), "drop")
            self.assertEqual(foreign["ct mark"], 0)
        # No mark is assigned by non-handshake packets, and another mark
        # is never overwritten by the marker.
        ordinary = dict(handshake, **{"tcp_synack": "no", "tcp_syn": "no", "ct mark": 0})
        self.assertEqual(self.policy.verdict("output", ordinary), "accept")
        self.assertEqual(ordinary["ct mark"], 0)
        other = dict(handshake, **{"ct mark": 1})
        self.assertEqual(self.policy.verdict("output", other), "accept")
        self.assertEqual(other["ct mark"], 1)
        # Public backend restrictions cannot be bypassed with the mark.
        backend = packet(**{"meta skuid": None, "ct mark": int(host.GATEWAY_FLOW_MARK,16)})
        self.assertEqual(self.policy.verdict("output", backend), "drop")

    def test_input_protects_backend_and_reserved_tls_port_without_stealing_unrelated_replies(self):
        for protocol in ("tcp", "udp"):
            inbound = packet(**{
                "protocol": protocol, "iifname": "eth0", "ip daddr": plan()["listen_ipv4"],
                "ip saddr": "192.0.2.10", "dport": 8443,
            })
            self.assertEqual(self.policy.verdict("input", inbound), "accept")
            for changes in ({"iifname": "eth1"}, {"ip daddr": "192.168.50.11"}, {"dport": 8789},
                            {"meta nfproto": "ipv6", "ip daddr": "fd00::2", "ip saddr": "2001:db8::1"}):
                self.assertEqual(self.policy.verdict("input", dict(inbound, **changes)), "drop")
            unrelated_reply = dict(inbound, **{"iifname": "eth1", "ct direction": "reply"})
            self.assertEqual(self.policy.verdict("input", unrelated_reply), "accept")
        self.assertEqual(self.policy.verdict("input", packet()), "accept")
        self.assertEqual(self.policy.verdict("input", packet(**{"dport": 22, "iifname": "eth1"})), "accept")
        self.assertEqual(self.policy.verdict("output", packet(**{
            "meta skuid": 2200, "dport": 443, "oifname": "eth0", "ip daddr": "192.0.2.10",
        })), "accept")

    def test_existing_base_chain_reject_is_a_real_prerequisite_not_overridden_by_our_accept(self):
        old_plan = dict(existing_plan(), admin_port=8788)
        original_text = base.nft_rules(old_plan)
        original = Policy(original_text)
        reply = packet(**{
            "meta skuid": plan()["bynet_uid"], "sport": 8789, "dport": 40000,
            "ct direction": "reply", "ct state": "established",
        })
        self.assertEqual(self.policy.verdict("output", reply), "accept")
        self.assertEqual(original.verdict("output", reply), "reject")
        self.assertEqual(combined("output", reply, self.policy, original), "reject")
        denied = "add rule inet bynet_stage bynet_output ip daddr @denied_ipv4 reject"
        line = "add rule inet bynet_stage bynet_output " + host.compatibility_rule(plan()).split(" comment ")[0]
        compatible = Policy(original_text.replace(denied, line + "\n" + denied, 1))
        self.assertEqual(combined("output", reply, self.policy, compatible), "accept")
        self.assertEqual(combined("output", packet(), self.policy, compatible), "accept")
        for changes in ({"ct direction": "original"}, {"ct state": "new"}, {"sport": 8790},
                        {"oifname": "eth0"}, {"ip daddr": "192.168.50.1"}):
            self.assertNotEqual(combined("output", dict(reply, **changes), self.policy, compatible), "accept")
        # Moving the same acceptance after the terminal reject cannot help.
        after = Policy(original_text.replace(denied + " with icmpx type admin-prohibited",
                                              denied + " with icmpx type admin-prohibited\n" + line, 1))
        self.assertEqual(combined("output", reply, self.policy, after), "reject")


class FileAndCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-public-host-test-", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Keep all test files in the repository. Development ancestors can be
        # group-writable; model secure root-owned deployment ancestors without
        # chmod or weakening the actual validator. Fixture directories/files
        # below ROOT retain their real modes, ownership and no-follow behavior.
        ancestors = set()
        for parent in (ROOT, *ROOT.parents):
            info = parent.stat()
            ancestors.add((info.st_dev, info.st_ino))
        real_fstat = os.fstat

        def synthetic_secure_ancestors(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) in ancestors:
                fields = list(info)
                fields[0] &= ~0o022
                fields[4] = 0
                return os.stat_result(fields)
            return info

        patcher = mock.patch.object(base.os, "fstat", side_effect=synthetic_secure_ancestors)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.source = self.root / "plan.json"
        self.source.write_text(json.dumps(plan()))
        self.source.chmod(0o600)

    def invoke(self, *args):
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error), \
                mock.patch.object(socket, "socket", side_effect=AssertionError("network")), \
                mock.patch.object(subprocess, "run", side_effect=AssertionError("process")), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("process")):
            try:
                code = host.main(args)
            except SystemExit as exc:
                code = exc.code
        return code, output.getvalue(), error.getvalue()

    def test_dry_run_changes_nothing_and_reports_unverified_prerequisite(self):
        before = list(self.root.iterdir())
        code, output, error = self.invoke("--plan", str(self.source), "--dry-run")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(output), {
            "dry_run": True, "plan_valid": True, "artifact_count": 8, "artifacts_written": False,
            "host_readiness_verified": False, "existing_firewall_amendment_required": True,
            "credentials_included": False,
        })
        self.assertEqual(list(self.root.iterdir()), before)
        for sensitive in (str(self.source), plan()["listen_ipv4"], plan()["public_host"], plan()["gateway_sha512"]):
            self.assertNotIn(sensitive, output)
        self.assertEqual(self.invoke("--plan", str(self.source))[0], 2)

    def test_output_is_new_owner_only_and_existing_paths_are_not_reused(self):
        output = self.root / "bundle"
        self.assertEqual(self.invoke("--plan", str(self.source), "--output", str(output))[0], 0)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        self.assertEqual({p.name for p in output.iterdir()}, set(host.render(plan())))
        for child in output.iterdir():
            self.assertEqual(stat.S_IMODE(child.stat().st_mode), 0o600)
        self.assertEqual(self.invoke("--plan", str(self.source), "--output", str(output))[0], 2)
        alias = self.root / "alias"
        alias.symlink_to(output, target_is_directory=True)
        self.assertEqual(self.invoke("--plan", str(self.source), "--output", str(alias))[0], 2)

    def test_private_plan_modes_links_and_ancestors_are_enforced(self):
        self.source.chmod(0o644)
        self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 2)
        self.source.chmod(0o600)
        link = self.root / "link.json"
        link.symlink_to(self.source)
        self.assertEqual(self.invoke("--plan", str(link), "--dry-run")[0], 2)
        hard = self.root / "hard.json"
        os.link(self.source, hard)
        self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 2)
        hard.unlink()
        self.root.chmod(0o755)
        self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 2)
        self.root.chmod(0o700)
        unsafe = self.root / "unsafe"
        unsafe.mkdir(mode=0o700)
        private = unsafe / "private"
        private.mkdir(mode=0o700)
        nested = private / "plan.json"
        nested.write_text(json.dumps(plan()))
        nested.chmod(0o600)
        unsafe.chmod(0o777)
        self.assertEqual(self.invoke("--plan", str(nested), "--dry-run")[0], 2)

    def test_malformed_duplicate_oversized_and_unrecognized_inputs_have_fixed_errors(self):
        raw = json.dumps(plan())
        samples = ["[]", "{", raw[:-1] + ', "gateway_uid": 2103}',
                   raw.replace('"gateway_uid": 2103', '"gateway_uid": NaN'),
                   " " * (base.MAX_PLAN_BYTES + 1), json.dumps(dict(plan(), token="synthetic-secret"))]
        for sample in samples:
            self.source.write_text(sample)
            code, output, error = self.invoke("--plan", str(self.source), "--dry-run")
            self.assertEqual((code, output), (2, ""))
            self.assertEqual(error, '{"error":"Cannot validate or render private public-host artifacts."}\n')
            self.assertNotIn(str(self.source), error)
            self.assertNotIn("synthetic-secret", error)


if __name__ == "__main__":
    unittest.main()
