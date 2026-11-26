#!/usr/bin/env python3
"""Disposable network-namespace lab for service-UID egress isolation.

Run only on the authorized dedicated Linux test Pi as root. No host firewall
changes, external routes, persistent service settings, or real client data.
The policy is a lab prototype, not production isolation certification.
"""
import os
import pwd
import secrets
import socket
import subprocess
import sys
import time

PRIVATE4 = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4"
PRIVATE6 = "::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8, ::ffff:0:0/96"

SERVER = r"""
import socket, sys
family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
with socket.socket(family, socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[1], int(sys.argv[2])))
    s.listen(16)
    while True:
        c, _ = s.accept()
        with c:
            c.sendall(b'canary')
"""

CLIENT = r"""
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.5) as s:
    assert s.recv(16) == b'canary'
"""

def run(args, check=True, **kwargs):
    p = subprocess.run(args, capture_output=True, text=True, timeout=8, **kwargs)
    if check and p.returncode:
        raise RuntimeError("lab command failed: " + args[0] + ": " + p.stderr.strip()[:300])
    return p

def ns(name, *args):
    return ["ip", "netns", "exec", name, *args]

def main():
    if os.geteuid():
        raise SystemExit("This isolated lab requires root on the dedicated test host")
    uid = pwd.getpwnam("xray").pw_uid
    token = secrets.token_hex(4)
    a, b = "fvea-" + token, "fveb-" + token
    va, vb = "fa" + token, "fb" + token
    created = []
    procs = []
    veth_created = False
    # Refuse name collisions before making any changes.
    existing = run(["ip", "netns", "list"]).stdout.splitlines()
    if any(line.split()[0] in (a, b) for line in existing if line.strip()):
        raise RuntimeError("lab namespace name collision")
    if any(run(["ip", "link", "show", "dev", dev], check=False).returncode == 0
           for dev in (va, vb)):
        raise RuntimeError("lab interface name collision")
    try:
        for n in (a, b):
            run(["ip", "netns", "add", n])
            created.append(n)
            run(["ip", "-n", n, "link", "set", "lo", "up"])
        run(["ip", "link", "add", va, "type", "veth", "peer", "name", vb])
        veth_created = True
        run(["ip", "link", "set", va, "netns", a])
        run(["ip", "link", "set", vb, "netns", b])
        # Documentation addresses simulate approved external destinations.
        # No connection to the host LAN or the Internet exists in either namespace.
        for n, dev, ips in (
            (a, va, ("192.0.2.1/30", "10.255.123.1/30", "2001:db8:123::1/64", "fd00:123::1/64")),
            (b, vb, ("192.0.2.2/30", "10.255.123.2/30", "2001:db8:123::2/64", "fd00:123::2/64")),
        ):
            run(["ip", "-n", n, "link", "set", dev, "up"])
            for ip in ips:
                args = ["ip", "-n", n, "addr", "add", ip, "dev", dev]
                if ":" in ip:
                    args.append("nodad")
                run(args)
            for fam in ("-4", "-6"):
                assert not run(["ip", "-n", n, fam, "route", "show", "default"]).stdout.strip()
        print("namespaces_without_default_routes: PASS", flush=True)
        endpoints = [("192.0.2.2", 18601), ("10.255.123.2", 18602),
                     ("2001:db8:123::2", 18603), ("fd00:123::2", 18604)]
        def start(n, addr, port, service=False):
            prefix = ["runuser", "-u", "xray", "--"] if service else []
            p = subprocess.Popen(ns(n, *prefix, sys.executable, "-c", SERVER, addr, str(port)),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(p)
        def probe(n, addr, port, service=False):
            prefix = ["runuser", "-u", "xray", "--"] if service else []
            return run(ns(n, *prefix, sys.executable, "-c", CLIENT, addr, str(port)),
                       check=False).returncode == 0
        for addr, port in endpoints:
            start(b, addr, port)
        start(a, "10.255.123.1", 18605, service=True)
        time.sleep(.3)
        assert all(p.poll() is None for p in procs), "lab listener did not start"
        assert all(probe(a, addr, port, service=True) for addr, port in endpoints), "pre-policy reachability"
        assert probe(b, "10.255.123.1", 18605), "pre-policy inbound response"
        print("all_canaries_reachable_before_policy: PASS", flush=True)
        rules = f"""table inet familyvpn_lab {{
            chain output {{
                type filter hook output priority filter; policy accept;
                meta skuid {uid} ct direction reply ct state established,related accept
                meta skuid {uid} ip daddr {{ {PRIVATE4} }} counter reject
                meta skuid {uid} ip6 daddr {{ {PRIVATE6} }} counter reject
            }}
        }}"""
        run(ns(a, "nft", "-c", "-f", "-"), input=rules)
        run(ns(a, "nft", "-f", "-"), input=rules)
        for (addr, port), allowed, name in zip(
                endpoints, [True, False, True, False],
                ["simulated_external_ipv4", "private_ipv4_blocked",
                 "simulated_external_ipv6", "private_ipv6_blocked"]):
            assert probe(a, addr, port, service=True) == allowed, name
            print(name + ": PASS", flush=True)
        assert probe(b, "10.255.123.1", 18605), "service reply to inbound peer blocked"
        print("established_inbound_reply_preserved: PASS", flush=True)
        assert probe(a, "10.255.123.2", 18602), "unrelated UID unexpectedly blocked"
        print("other_uid_unaffected: PASS", flush=True)
        # Remove only this disposable namespace's own table and retest baseline.
        run(ns(a, "nft", "delete", "table", "inet", "familyvpn_lab"))
        assert all(probe(a, addr, port, service=True) for addr, port in endpoints)
        print("namespace_policy_rollback: PASS", flush=True)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        for n in reversed(created):
            run(["ip", "netns", "del", n], check=False)
        # If an early failure left an endpoint in the root namespace, remove
        # only the uniquely named lab pair. Never touch existing interfaces.
        for dev in (va, vb) if veth_created else ():
            if run(["ip", "link", "show", "dev", dev], check=False).returncode == 0:
                run(["ip", "link", "del", "dev", dev], check=False)
    existing = run(["ip", "netns", "list"]).stdout
    assert not any(line.split()[0] in (a, b) for line in existing.splitlines() if line.strip())
    print("namespace_cleanup: PASS", flush=True)
    print("LAB_RESULT: PASS (synthetic lab only; DNS, WAN and production rules not tested)", flush=True)

if __name__ == "__main__":
    main()
