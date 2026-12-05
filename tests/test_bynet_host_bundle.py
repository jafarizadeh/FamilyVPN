"""Synthetic offline renderer checks. No sockets, nft execution or host inspection."""
import ast
import configparser
from contextlib import redirect_stderr, redirect_stdout
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile
import unittest
from unittest import mock

from scripts import bynet_host_bundle as bundle


ROOT = Path(__file__).resolve().parents[1]


def plan():
    # Synthetic validation fixture, never a deployment endpoint or network target.
    return {
        "release_dir": "/opt/bynet/releases/offline_test-1",
        "state_dir": bundle.STATE, "runtime_config": bundle.RUNTIME_CONFIG,
        "ingress_config": bundle.INGRESS_CONFIG, "bynet_uid": 2101, "ingress_uid": 2102,
        "listen_ipv4": "192.168.50.10", "public_ipv4": str(ipaddress.IPv4Address(0x08080404)),
        "egress_interface": "eth0", "data_port_start": 22000, "api_port_start": 23000,
        "open_slots": [19, 0, 3], "admin_port": 24000,
        "memory_high_mb": 256, "memory_max_mb": 512,
    }


def unit(text):
    result = configparser.ConfigParser(interpolation=None, strict=False)
    result.optionxform = str
    result.read_string(text)
    return result


class NftContract:
    """Interpret only the emitted predicate subset, not nft/kernel semantics.

    This tests packet-policy regressions and rule order without invoking nft.
    The operator must separately validate netlink syntax and real conntrack.
    """
    def __init__(self, text):
        self.chains = {}
        self.sets = {}
        self.base = set()
        statements = [line for line in text.splitlines() if not line.startswith("#")]
        assert statements.pop(0) == "create table inet bynet_stage"
        for line in statements:
            match = re.fullmatch(r"add set inet bynet_stage (\w+) \{ type (ipv4_addr|inet_service); (?:flags interval; )?elements = \{ (.+) \}; \}", line)
            if match:
                self.sets[match[1]] = match[3].split(", ")
                continue
            match = re.fullmatch(r"add chain inet bynet_stage (\w+)(?: \{ type filter hook (input|output) priority -10; policy accept; \})?", line)
            if match:
                self.chains[match[1]] = []
                if match[2]:
                    assert match[1] == match[2]
                    self.base.add(match[1])
                continue
            match = re.fullmatch(r"add rule inet bynet_stage (\w+) (.+)", line)
            assert match, "Unexpected nft statement"
            tokens = re.findall(r'"[^"]*"|!=|[{},;]|[^\s{},;]+', match[2])
            predicates = []
            while tokens[0] not in ("accept", "drop", "reject", "jump"):
                field = tokens.pop(0)
                if field in ("ip", "meta", "tcp", "udp", "ct"):
                    field += " " + tokens.pop(0)
                assert field in ("iifname", "oifname", "ip daddr", "ip saddr", "meta skuid",
                                 "meta nfproto", "tcp dport", "tcp sport", "udp dport",
                                 "ct state", "ct direction")
                negate = tokens[0] == "!="
                if negate:
                    tokens.pop(0)
                item = tokens.pop(0)
                if item == "{":
                    values = []
                    while tokens[0] != "}":
                        value = tokens.pop(0)
                        if value != ",":
                            values.append(value)
                    tokens.pop(0)
                else:
                    values = self.sets[item[1:]] if item.startswith("@") else [item.strip('"')]
                predicates.append((field, negate, values))
            assert tokens in (["accept"], ["drop"], ["reject", "with", "icmpx", "type", "admin-prohibited"]) or (len(tokens) == 2 and tokens[0] == "jump")
            self.chains[match[1]].append((predicates, tokens))
        assert self.base == {"input", "output"}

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
                if field in ("ip daddr", "ip saddr"):
                    inside = any(ipaddress.ip_address(actual) in ipaddress.ip_network(v, strict=False) for v in values)
                elif type(actual) is int:
                    inside = any(int(v.split("-")[0]) <= actual <= int(v.split("-")[-1]) for v in values)
                else:
                    inside = actual in values
                if inside == negate:
                    matched = False
                    break
            if matched:
                return self.verdict(action[1], packet) if action[0] == "jump" else action[0]
        assert chain in self.base, "A dedicated UID chain must end in rejection"
        return "accept"


def packet(**changes):
    value = {"protocol": "tcp", "dport": 22000, "sport": 40000, "iifname": "eth0",
             "oifname": "eth0", "ip daddr": plan()["public_ipv4"], "ip saddr": "192.168.50.10",
             "meta skuid": 2101, "meta nfproto": "ipv4", "ct state": "new", "ct direction": "original"}
    value.update(changes)
    return value


class ValidationTests(unittest.TestCase):
    def test_exact_schema_and_deterministic_slot_order(self):
        original = plan()
        sorted_plan = dict(original, open_slots=[0, 3, 19])
        self.assertEqual(bundle.render(original), bundle.render(sorted_plan))
        self.assertEqual(original["open_slots"], [19, 0, 3])
        for bad in (None, [], {}, dict(original, token="synthetic-secret")):
            with self.subTest(bad_type=type(bad).__name__), self.assertRaises(bundle.PlanError):
                bundle.render(bad)
        for field in original:
            missing = original.copy()
            del missing[field]
            with self.subTest(missing=field), self.assertRaises(bundle.PlanError):
                bundle.render(missing)

    def test_arbitrary_strings_cannot_inject(self):
        for field, value in plan().items():
            if not isinstance(value, str):
                continue
            for suffix in ("\nExecStart=/bin/sh", '"; drop', "%n", "$(id)", "`id`", "\\", "\r", "\x00", " ", "/../x"):
                with self.subTest(field=field, suffix=repr(suffix)), self.assertRaises(bundle.PlanError):
                    bundle.render(dict(plan(), **{field: value + suffix}))
        for release in ("/opt/bynet/releases/..", "/opt/bynet/releases/x/y", "/tmp/release", "relative"):
            with self.assertRaises(bundle.PlanError):
                bundle.render(dict(plan(), release_dir=release))

    def test_uids_numbers_ports_and_memory_bounds(self):
        invalid = {
            "bynet_uid": [0, 99, True, "2101", 2102, 65534, 65535, 4294967295],
            "ingress_uid": [0, 99, 2101, 2102.0],
            "data_port_start": [0, 1023, 65517, True, 23000, 22981, 23981, 18425],
            "api_port_start": [22019, 21981, 24000, 18444],
            "admin_port": [22, 443, 18444, 22000, 22019, 23019, 65536, False],
            "open_slots": [[], list(range(21)), [0, 0], [20], [-1], [True], ["0"], None],
            "memory_high_mb": [127, 512, 1025, "256", True],
            "memory_max_mb": [127, 256, 1025, 512.0],
            "egress_interface": ["lo", "-eth0", "a" * 16, "eth0:0", "éth0", "", None],
        }
        for field, values in invalid.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(bundle.PlanError):
                    bundle.render(dict(plan(), **{field: value}))
        bundle.render(dict(plan(), data_port_start=65516, open_slots=list(range(20))))
        bundle.render(dict(plan(), data_port_start=1024, api_port_start=1044, admin_port=1064,
                           memory_high_mb=128, memory_max_mb=1024, bynet_uid=100, ingress_uid=101))

    def test_false_public_and_non_rfc1918_listen(self):
        false_public = ["0.0.0.0", "10.1.2.3", "100.64.1.2", "127.0.0.1", "169.254.1.2",
                        "172.16.0.1", "192.0.0.9", "192.0.2.1", "192.168.240.1", "198.18.0.1",
                        "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
                        "::1", "::ffff:192.0.2.1", "008.008.004.004", 123, True]
        for value in false_public:
            with self.subTest(value=value), self.assertRaises(bundle.PlanError):
                bundle.render(dict(plan(), public_ipv4=value))
        for value in false_public[:1] + ["10.0.0.0", "10.255.255.255", "172.31.255.255", "192.168.0.0",
                                        "192.168.255.255", "100.64.1.2", "127.0.0.1", plan()["public_ipv4"]]:
            with self.subTest(value=value), self.assertRaises(bundle.PlanError):
                bundle.render(dict(plan(), listen_ipv4=value))
        for value in ("10.1.2.3", "172.16.1.2", "192.168.2.3"):
            bundle.render(dict(plan(), listen_ipv4=value))


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.artifacts = bundle.render(plan())
        self.model = NftContract(self.artifacts["bynet.nft"])

    def test_exact_artifacts_and_atomic_own_table_only(self):
        self.assertEqual(set(self.artifacts), {"bynet.slice", "bynet-api.service", "bynet-runtime.service",
                                             "bynet-ingress.service", "bynet-firewall.service", "bynet.nft",
                                             "bynet-stop.nft", "ROLLBACK.txt"})
        self.assertEqual(self.artifacts["bynet-stop.nft"].splitlines()[-1], "destroy table inet bynet_stage")
        all_text = "\n".join(self.artifacts.values())
        for forbidden in ("familyvpn", "flush ruleset", "flush table", "/etc/nftables.conf", "sudo", "PrivateNetwork", "SystemCallFilter", "admin.token", "LoadCredential", "SetCredential"):
            self.assertNotIn(forbidden, all_text)
        self.assertNotIn("log ", self.artifacts["bynet.nft"])
        self.assertEqual(len([s for s in self.artifacts["bynet.nft"].splitlines() if s.startswith("create table ")]), 1)

    def test_reserved_network_contract_matches_production_source(self):
        tree = ast.parse((ROOT / "backend/bynet/runtime.py").read_text())
        denied = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == "DENIED" for t in n.targets))
        self.assertEqual(list(bundle.DENIED_IPV4) + ["::/0"], denied)

    def test_units_permissions_dependencies_budget_and_cli(self):
        from backend.bynet.cli import parser as admin_parser
        for name in ("api", "runtime", "ingress"):
            text = self.artifacts[f"bynet-{name}.service"]
            u = unit(text)
            s = u["Service"]
            self.assertEqual(s["User"], "bynet-ingress" if name == "ingress" else "bynet")
            self.assertEqual(s["Group"], s["User"])
            self.assertEqual(s["CapabilityBoundingSet"], "")
            self.assertEqual(s["AmbientCapabilities"], "")
            self.assertEqual(s["Slice"], "bynet.slice")
            self.assertEqual(s["Restart"], "on-failure")
            self.assertEqual(s["RestartSec"], "5s")
            self.assertEqual(s["UMask"], "0077")
            self.assertEqual(s["KillMode"], "mixed" if name == "runtime" else "control-group")
            self.assertEqual(s["TimeoutStopSec"], "60s" if name == "runtime" else "20s")
            self.assertEqual(s["RestrictAddressFamilies"], "AF_UNIX AF_INET AF_INET6")
            self.assertEqual(s["ProtectSystem"], "strict")
            for setting in ("NoNewPrivileges", "PrivateTmp", "ProtectHome", "ProtectKernelTunables",
                            "ProtectKernelModules", "ProtectControlGroups"):
                self.assertEqual(s[setting], "yes")
            self.assertEqual(s["StandardOutput"], "null")
            self.assertEqual(s["StandardError"], "journal" if name in ("runtime", "ingress") else "null")
            self.assertEqual(u["Unit"].get("Upholds"), "bynet-ingress.service" if name == "runtime" else None)
            self.assertIn("Environment=GOMAXPROCS=2\n", text)
            deps = "bynet-firewall.service" + (" bynet-runtime.service" if name == "ingress" else "")
            self.assertEqual(u["Unit"]["BindsTo"], deps)
            self.assertEqual(u["Unit"]["Requires"], deps)
            self.assertEqual(u["Unit"]["After"], "network-online.target " + deps)
            command = shlex.split(s["ExecStart"])
            self.assertEqual(command[0], "/usr/bin/python3")
            self.assertTrue(command[1].startswith(plan()["release_dir"] + "/scripts/"))
            pre = shlex.split(s["ExecStartPre"])
            self.assertEqual(pre[:2], ["/usr/bin/python3", "-c"])
            uid = plan()["ingress_uid" if name == "ingress" else "bynet_uid"]
            with mock.patch("os.getuid", return_value=uid), self.assertRaises(SystemExit) as result:
                exec(pre[2], {})
            self.assertFalse(result.exception.code)
            with mock.patch("os.getuid", return_value=uid + 10), self.assertRaises(SystemExit) as result:
                exec(pre[2], {})
            self.assertTrue(result.exception.code)
            if name == "ingress":
                self.assertEqual(command[2:], ["--config", bundle.INGRESS_CONFIG])
                self.assertNotIn("ReadWritePaths", s)
                self.assertEqual(s["InaccessiblePaths"], "/var/lib/bynet")
            else:
                args = admin_parser().parse_args(command[2:])
                self.assertEqual(str(args.state), bundle.STATE)
                self.assertEqual(str(args.config), bundle.RUNTIME_CONFIG)
                self.assertEqual(args.command, "serve" if name == "api" else "runtime")
                self.assertNotIn("--runtime", command)
                self.assertEqual(s["ReadWritePaths"], bundle.STATE)
        firewall = unit(self.artifacts["bynet-firewall.service"])["Service"]
        self.assertEqual(firewall["CapabilityBoundingSet"], "CAP_NET_ADMIN")
        self.assertEqual(firewall["RestrictAddressFamilies"], "AF_UNIX AF_NETLINK")
        self.assertEqual(firewall["RemainAfterExit"], "yes")
        prefix = "/usr/sbin/nft "
        path = plan()["release_dir"] + "/host/"
        self.assertEqual(firewall["ExecStartPre"], prefix + "-c -f " + path + "bynet.nft")
        self.assertEqual(firewall["ExecStart"], prefix + "-f " + path + "bynet.nft")
        self.assertEqual(firewall["ExecStop"], prefix + "-f " + path + "bynet-stop.nft")
        budget = unit(self.artifacts["bynet.slice"])["Slice"]
        self.assertEqual((budget["MemoryHigh"], budget["MemoryMax"], budget["TasksMax"]), ("256M", "512M", "512"))

    def test_ingress_cli_and_config_source_contract(self):
        # Contract only: never load a private config, bind a listener or run ingress tests.
        from scripts.bynet_ingress import main
        from backend.bynet.ingress import Settings
        settings = Settings(listen_address=plan()["listen_ipv4"],
                            ports=tuple(plan()["data_port_start"] + s for s in sorted(plan()["open_slots"])),
                            expected_upstream_uid=plan()["bynet_uid"])
        self.assertEqual(settings.ports, (22000, 22003, 22019))
        self.assertEqual(settings.expected_upstream_uid, plan()["bynet_uid"])
        with mock.patch("scripts.bynet_ingress.Settings.load", side_effect=ValueError), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--config", bundle.INGRESS_CONFIG]), 2)

    def test_input_only_exact_public_relay_and_local_endpoints(self):
        for port in (22000, 22003, 22019):
            self.assertEqual(self.model.verdict("input", packet(**{"ip daddr": plan()["listen_ipv4"], "dport": port})), "accept")
            for delta in ({"iifname": "eth1"}, {"ip daddr": "192.168.50.11"},
                          {"protocol": "udp"}, {"meta nfproto": "ipv6", "ip daddr": "::1"}):
                self.assertEqual(self.model.verdict("input", packet(**{"ip daddr": plan()["listen_ipv4"], "dport": port, **delta})), "drop")
        for port in (22001, 23000, 23019, 24000):
            self.assertEqual(self.model.verdict("input", packet(**{"ip daddr": plan()["listen_ipv4"], "dport": port})), "drop")
            self.assertEqual(self.model.verdict("input", packet(**{"iifname": "lo", "ip daddr": "127.0.0.1", "dport": port})), "accept")
        for port in (22, 443, 18444, 21999, 22020, 23020):
            self.assertEqual(self.model.verdict("input", packet(dport=port)), "accept")

    def test_unrelated_return_traffic_on_reserved_source_ports_is_preserved(self):
        for protocol in ("tcp", "udp"):
            for port in (22000, 22001, 23000, 23019, 24000):
                reply = packet(**{"protocol": protocol, "dport": port, "sport": 443,
                                  "iifname": "eth1", "ct state": "established",
                                  "ct direction": "reply", "meta skuid": 3100})
                self.assertEqual(self.model.verdict("input", reply), "accept")
                self.assertEqual(self.model.verdict("input", dict(reply, **{"ct direction": "original"})), "drop")

    def test_stats_and_worker_uid_protection_precedes_established(self):
        for state in ("new", "established"):
            for uid in (0, 2101, 2102, 3100):
                common = {"oifname": "lo", "ip daddr": "127.0.0.1", "meta skuid": uid, "ct state": state}
                self.assertEqual(self.model.verdict("output", packet(**common, dport=23000)), "accept" if uid == 2101 else "drop")
                self.assertEqual(self.model.verdict("output", packet(**common, dport=22000)), "accept" if uid in (2101, 2102) else "drop")

    def test_relay_has_only_open_workers_and_established_ingress_replies(self):
        common = {"meta skuid": 2102}
        self.assertEqual(self.model.verdict("output", packet(**common, **{"oifname": "lo", "ip daddr": "127.0.0.1"})), "accept")
        for delta in ({}, {"ip daddr": "192.168.50.1"}, {"oifname": "lo", "ip daddr": "127.0.0.1", "dport": 22001},
                      {"oifname": "lo", "ip daddr": "127.0.0.1", "dport": 24000},
                      {"oifname": "lo", "ip daddr": "127.0.0.1", "protocol": "udp"},
                      {"meta nfproto": "ipv6", "ip daddr": "::1"}):
            self.assertEqual(self.model.verdict("output", packet(**common, **delta)), "reject")
        reply = packet(**common, **{"sport": 22000, "dport": 40000, "ct state": "established", "ct direction": "reply"})
        self.assertEqual(self.model.verdict("output", reply), "accept")
        for delta in ({"ct direction": "original"}, {"ct state": "new"}, {"oifname": "eth1"}, {"sport": 22001}):
            self.assertEqual(self.model.verdict("output", dict(reply, **delta)), "reject")

    def test_bynet_reserved_hairpin_ipv6_and_wrong_interface_denied(self):
        public_destination = str(ipaddress.IPv4Address(0x01010101))
        for state in ("new", "established"):
            for network in bundle.DENIED_IPV4:
                destination = str(ipaddress.IPv4Network(network).network_address + 1)
                self.assertEqual(self.model.verdict("output", packet(**{"ip daddr": destination, "ct state": state})), "reject")
            self.assertEqual(self.model.verdict("output", packet(**{"ct state": state})), "reject")
            self.assertEqual(self.model.verdict("output", packet(**{"ip daddr": public_destination, "ct state": state})), "accept")
            self.assertEqual(self.model.verdict("output", packet(**{"ip daddr": public_destination, "oifname": "eth1", "ct state": state})), "reject")
        self.assertEqual(self.model.verdict("output", packet(**{"meta nfproto": "ipv6", "ip daddr": "::1"})), "reject")
        for port in (22000, 23000, 24000):
            reply = packet(**{"ip saddr": "127.0.0.1", "ip daddr": "127.0.0.1", "oifname": "lo",
                              "sport": port, "dport": 40000, "ct state": "established", "ct direction": "reply"})
            self.assertEqual(self.model.verdict("output", reply), "accept")

    def test_other_uids_keep_unrelated_traffic(self):
        for uid in (0, 3100):
            for destination in ("192.168.50.1", "127.0.0.1", plan()["public_ipv4"]):
                for port in (22, 443, 18444, 24000):
                    self.assertEqual(self.model.verdict("output", packet(**{"meta skuid": uid, "ip daddr": destination,
                                                                          "oifname": "lo", "dport": port})), "accept")


class FileAndCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-host-offline-", dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        # Sandboxes may map /tmp's root owner to nobody. Simulate the required
        # root-owned sticky ancestor; never weaken production validation or chmod /tmp.
        tmp_info = os.stat("/tmp")
        real_fstat = os.fstat

        def synthetic_tmp_owner(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (tmp_info.st_dev, tmp_info.st_ino):
                fields = list(info)
                fields[4] = 0  # stat_result.st_uid
                return os.stat_result(fields)
            return info

        patcher = mock.patch.object(bundle.os, "fstat", side_effect=synthetic_tmp_owner)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = Path(self.temp.name)
        self.source = self.root / "operator.json"
        self.source.write_text(json.dumps(plan()))
        self.source.chmod(0o600)

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch("socket.socket", side_effect=AssertionError("No sockets")), mock.patch("subprocess.Popen", side_effect=AssertionError("No execution")):
            try:
                code = bundle.main(list(args))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_counts_only_no_writes_and_no_implicit_output(self):
        before = list(self.root.iterdir())
        code, out, err = self.invoke("--plan", str(self.source), "--dry-run")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"dry_run": True, "plan_valid": True, "artifact_count": 8,
                                          "open_slot_count": 3, "artifacts_written": False, "host_readiness_verified": False})
        self.assertEqual(list(self.root.iterdir()), before)
        for args in (("--plan", str(self.source)), ("--plan", str(self.source), "--dry-run", "--output", str(self.root / "out"))):
            self.assertEqual(self.invoke(*args)[0], 2)
        self.assertEqual(list(self.root.iterdir()), before)

    def test_render_private_new_directory_only(self):
        output = self.root / "out"
        args = ("--plan", str(self.source), "--output", str(output))
        self.assertEqual(self.invoke(*args)[0], 0)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        expected = bundle.render(plan())
        self.assertEqual({p.name for p in output.iterdir()}, set(expected))
        for file in output.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            self.assertEqual(file.read_text(), expected[file.name])
        self.assertEqual(self.invoke(*args)[0], 2)
        self.assertEqual({p.name: p.read_text() for p in output.iterdir()}, expected)

    def test_no_sensitive_values_in_any_diagnostic(self):
        for raw in (json.dumps(dict(plan(), token="SYNTHETIC_SECRET_MARKER")),
                    '{"public_ipv4":"SYNTHETIC_SECRET_MARKER",', "[" * 2000,
                    '{"x":1,"x":2}', '{"x":NaN}', "x" * (bundle.MAX_PLAN_BYTES + 1)):
            self.source.write_text(raw)
            code, out, err = self.invoke("--plan", str(self.source), "--dry-run")
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertEqual(err, '{"error":"Cannot validate or render private host artifacts."}\n')
        code, out, err = self.invoke("--SYNTHETIC_SECRET_MARKER", plan()["public_ipv4"])
        self.assertEqual(code, 2)
        self.assertEqual(err, "Invalid command arguments. Use --help.\n")

    def test_file_ownership_modes_links_types_and_parents(self):
        for mode in (0o644, 0o640, 0o660, 0o700):
            self.source.chmod(mode)
            self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 2)
        self.source.chmod(0o400)
        self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 0)
        link = self.root / "link.json"
        link.symlink_to(self.source)
        self.assertEqual(self.invoke("--plan", str(link), "--dry-run")[0], 2)
        link.unlink()
        os.link(self.source, link)
        self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 2)
        link.unlink()
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        self.assertEqual(self.invoke("--plan", str(fifo), "--dry-run")[0], 2)
        directory = self.root / "directory"
        directory.mkdir(mode=0o700)
        self.assertEqual(self.invoke("--plan", str(directory), "--dry-run")[0], 2)
        self.root.chmod(0o755)
        self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 2)
        self.root.chmod(0o700)
        with mock.patch.object(bundle.os, "geteuid", return_value=os.geteuid() + 1):
            self.assertEqual(self.invoke("--plan", str(self.source), "--dry-run")[0], 2)

    def test_output_rejects_system_relative_and_symlink_paths(self):
        link = self.root / "linked"
        link.symlink_to(self.root, target_is_directory=True)
        for value in ("out", "/etc/bynet-test", "/opt/bynet/releases/test/host", str(self.root / ".." / "out"),
                      str(link), str(link / "out"), str(self.root / "x%y"), str(self.root / "out") + "/"):
            with self.subTest(path_kind=value):
                self.assertEqual(self.invoke("--plan", str(self.source), "--output", value)[0], 2)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"operator.json", "linked"})


if __name__ == "__main__":
    unittest.main()
