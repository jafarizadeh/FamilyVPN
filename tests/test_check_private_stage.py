"""Synthetic tests for the read-only stage audit; no host/network access."""
import copy
import ipaddress
import unittest
from unittest import mock

from scripts import check_private_stage as audit
from scripts.private_stage import BLOCKED

ADDR = ipaddress.IPv4Address("192.168.50.1")
LAN = ipaddress.IPv4Network("192.168.50.0/24")
WAN = ipaddress.IPv4Address("8.8.4.4")  # Synthetic input, not an observed home endpoint.
CHANGED = ipaddress.IPv4Address("9.9.9.9")
UID = 12345


def nft_sample():
    base = {"family": "inet", "table": audit.TABLE}
    rows = [{"metainfo": {"json_schema_version": 1}},
            {"table": {"family": "inet", "name": audit.TABLE, "handle": 1}}]
    for n in ("input", "output"):
        rows.append({"chain": {**base, "name": n, "type": "filter", "hook": n,
                              "prio": -5, "policy": "accept", "handle": 2}})
    for n, rules in audit.expected_rules(ADDR, LAN, UID, WAN).items():
        for i, rule in enumerate(rules):
            rows.append({"rule": {**base, "chain": n, "expr": copy.deepcopy(rule),
                                  "handle": i+3}})
    # Kernel may aggregate adjacent networks and emit singleton IPs directly.
    values = rows[-2]["rule"]["expr"][1]["match"]["right"]["set"]
    converted = []
    for x in reversed(values):
        n = ipaddress.IPv4Network(x)
        converted.append(str(n.network_address) if n.prefixlen == 32
                         else {"prefix": {"addr": str(n.network_address), "len": n.prefixlen}})
    rows[-2]["rule"]["expr"][1]["match"]["right"]["set"] = converted
    return {"nftables": rows}


def config_sample():
    return {"inbounds": [{"listen": str(ADDR), "port": audit.PORT, "protocol": "vless",
                          "streamSettings": {"security": "tls"}}],
            "routing": {"domainStrategy": "IPOnDemand", "rules": [
                {"type": "field", "ip": list(BLOCKED)+[str(WAN)+"/32", "::/0"],
                 "outboundTag": "blocked"}]},
            "outbounds": [{"tag": "direct", "protocol": "freedom",
                            "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}}},
                           {"tag": "blocked", "protocol": "blackhole"}],
            "dns": {"servers": ["1.1.1.1", "1.0.0.1"], "queryStrategy": "UseIPv4"}}


class AuditTests(unittest.TestCase):
    def setUp(self):
        for name in ("subprocess.run", "pwd.getpwnam"):
            patcher = mock.patch(name, side_effect=AssertionError("unmocked host operation"))
            patcher.start()
            self.addCleanup(patcher.stop)

    def check(self, data, wan=WAN):
        audit.check_nft(data, ADDR, LAN, UID, wan)

    def test_semantically_equivalent_kernel_set_and_handles(self):
        data = nft_sample()
        self.check(data)
        data["nftables"][-1]["rule"]["handle"] = 9999
        self.check(data)

    def test_missing_or_additional_rule_fails(self):
        for mutation in (lambda a: a.pop(-1), lambda a: a.append(copy.deepcopy(a[-1])),
                         lambda a: a.pop(1), lambda a: a.pop(2)):
            data = nft_sample()
            mutation(data["nftables"])
            with self.assertRaises(audit.AuditError):
                self.check(data)

    def test_reordered_and_altered_rules_fail(self):
        data = nft_sample()
        rows = data["nftables"]
        rows[-1], rows[-2] = rows[-2], rows[-1]
        with self.assertRaises(audit.AuditError):
            self.check(data)
        data = nft_sample()
        data["nftables"][-1]["rule"]["expr"][-1] = {"accept": None}
        with self.assertRaises(audit.AuditError):
            self.check(data)

    def test_changed_wan_or_wrong_uid_fails(self):
        with self.assertRaises(audit.AuditError):
            self.check(nft_sample(), CHANGED)
        with self.assertRaises(audit.AuditError):
            audit.check_nft(nft_sample(), ADDR, LAN, UID+1, WAN)
        with self.assertRaises(audit.AuditError):
            audit.expected_rules(ADDR, LAN, 0, WAN)

    def test_chain_priority_and_extra_object_fail(self):
        data = nft_sample()
        data["nftables"][2]["chain"]["prio"] = 0
        with self.assertRaises(audit.AuditError):
            self.check(data)
        data = nft_sample()
        data["nftables"].append({"set": {"name": "extra"}})
        with self.assertRaises(audit.AuditError):
            self.check(data)

    def test_proxy_policy_agrees_with_wan_and_denies(self):
        config = config_sample()
        audit.check_config(config, ADDR, WAN)
        with self.assertRaises(audit.AuditError):
            audit.check_config(config, ADDR, CHANGED)
        for value in ("::/0", "10.0.0.0/8"):
            changed = copy.deepcopy(config)
            changed["routing"]["rules"][0]["ip"].remove(value)
            with self.assertRaises(audit.AuditError):
                audit.check_config(changed, ADDR, WAN)

    def test_proxy_listener_outbound_and_dns_changes_fail(self):
        for change in (lambda c: c["inbounds"][0].update(listen="0.0.0.0"),
                       lambda c: c["outbounds"][1].update(protocol="freedom"),
                       lambda c: c["dns"].update(queryStrategy="UseIP"),
                       lambda c: c["outbounds"][0]["streamSettings"]["sockopt"].update(domainStrategy="AsIs")):
            c = config_sample()
            change(c)
            with self.assertRaises(audit.AuditError):
                audit.check_config(c, ADDR, WAN)

    def test_invalid_wan_observations_fail(self):
        self.assertEqual(audit.parse_wan("foo=bar\nip=8.8.4.4\n"), WAN)
        for invalid in ("", "ip=8.8.4.4\nip=9.9.9.9", "ip=127.0.0.1",
                        "ip=224.0.0.1", "ip=::1", "ip=secret\n"):
            with self.assertRaises(audit.AuditError) as exc:
                audit.parse_wan(invalid)
            self.assertNotIn("secret", str(exc.exception))


if __name__ == "__main__":
    unittest.main()
