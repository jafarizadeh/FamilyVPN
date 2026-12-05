#!/usr/bin/env python3
"""Opt-in synthetic HTTPS flow lifecycle test in a disposable network namespace.

Run only as an operator inside a newly created network namespace, supplying the
parent namespace identity, a reviewed executable Caddy path, and the isolated
source checkout. No installed state, TLS credentials or production addresses
are read. Tests use synthetic UIDs and loopback addresses.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent-netns", required=True)
    parser.add_argument("--caddy", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/net") == args.parent_netns:
        raise SystemExit("Require a fresh operator-created network namespace.")
    # Refuse any additional interfaces; this is a loopback-only experiment.
    links = subprocess.check_output(["ip", "-j", "link", "show"])
    if [link["ifname"] for link in json.loads(links)] != ["lo"]:
        raise SystemExit("Require a loopback-only namespace.")
    if subprocess.check_output(["nft", "list", "tables"]).strip():
        raise SystemExit("Require empty synthetic firewall state.")
    sys.path.insert(0, str(args.source.resolve()))
    from scripts.bynet_public_host import gateway_continuation_rules
    from scripts import bynet_public_host as host
    from backend.bynet.http import CLIENT_ASSETS
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, capture_output=True)
    backend_port, gateway_port = 28789, 28443
    backend_uid, gateway_uid, foreign_uid = 61001, 61002, 61003
    # Match the generated expressions, changing only the synthetic port.
    rules = [r.replace("tcp sport 8443 ", f"tcp sport {gateway_port} ")
             for r in gateway_continuation_rules(
                 {"egress_interface":"lo","listen_ipv4":"127.0.0.2","gateway_uid":gateway_uid})]
    assert len(rules) == 3 and host.GATEWAY_FLOW_MARK in rules[0]
    firewall = f"""table inet bynet_gateway_lab {{
 chain output {{
  type filter hook output priority -20; policy accept;
  oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {backend_port} meta skuid {gateway_uid} ct direction original ct state {{ new, established }} accept
  oifname "lo" ip daddr 127.0.0.1 tcp dport {backend_port} counter drop
  oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {backend_port} meta skuid {backend_uid} ct direction reply ct state established accept
  oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {backend_port} ct direction reply counter drop
  meta skuid {gateway_uid} jump gateway_output
  {{DENY}}
  {{CONTINUATION}}
  oifname "lo" ip saddr 127.0.0.2 tcp sport {gateway_port} ct direction reply counter drop
 }}
 chain gateway_output {{
  {{HANDSHAKE}}
  oifname "lo" ip saddr 127.0.0.2 tcp sport {gateway_port} ct direction reply ct state established accept
  reject with icmpx type admin-prohibited
 }}
}}"""
    def apply(text):
        subprocess.run(["nft", "-f", "-"], input=text.encode(), check=True,
                       capture_output=True, timeout=5)

    def rendered(candidate):
        return (firewall.replace("{HANDSHAKE}", rules[0] if candidate else "")
                .replace("{DENY}", rules[1] if candidate else "")
                .replace("{CONTINUATION}", rules[2] if candidate else ""))

    children = []
    with tempfile.TemporaryDirectory(prefix="bynet-gateway-flow-lab-") as directory:
        root = Path(directory)
        root.chmod(0o755)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-days", "1", "-subj", "/CN=synthetic.invalid",
                        "-addext", "subjectAltName=IP:127.0.0.2",
                        "-keyout", str(key), "-out", str(cert)], check=True,
                       capture_output=True, timeout=10)
        os.chown(key, gateway_uid, gateway_uid)
        key.chmod(0o600)
        cert.chmod(0o644)
        storage = root / "storage"
        storage.mkdir(mode=0o700)
        os.chown(storage, gateway_uid, gateway_uid)
        config = {"admin":{"disabled":True,"config":{"persist":False}},
                  "logging":{"logs":{"default":{"writer":{"output":"discard"}}}},
                  "storage":{"module":"file_system","root":str(storage)},
                  "apps":{"tls":{"certificates":{"load_files":[{"certificate":str(cert),"key":str(key)}]}},
                          "http":{"servers":{"lab":{"listen":[f"127.0.0.2:{gateway_port}"],
                              "protocols":["h1","h2"],"automatic_https":{"disable":True},
                              "tls_connection_policies":[{}],"write_timeout":"10s",
                              "routes":[{"handle":[{"handler":"reverse_proxy",
                                  "upstreams":[{"dial":f"127.0.0.1:{backend_port}"}],
                                  "headers":{"request":{"set":{"Host":[f"127.0.0.1:{backend_port}"],
                                      "Origin":[f"http://127.0.0.1:{backend_port}"]}}}}]}]}}}}}
        conf = root / "caddy.json"
        conf.write_text(json.dumps(config))
        conf.chmod(0o644)
        def start(command, uid, **kwargs):
            proc = subprocess.Popen(command, user=uid, group=uid, extra_groups=[],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
            children.append(proc)
            return proc
        try:
            apply(rendered(False))
            backend = start([sys.executable, "-I", "-B", "-c",
                             f"import sys;sys.path.insert(0,{str(args.source)!r});"
                             f"from backend.bynet.http import Server;"
                             f"Server(('127.0.0.1',{backend_port}),None,public_only=True).serve_forever()"], backend_uid)
            gateway = start([str(args.caddy), "run", "--config", str(conf)], gateway_uid,
                            env=dict(os.environ,XDG_DATA_HOME=str(storage),XDG_CONFIG_HOME=str(storage)))
            context = ssl.create_default_context(cafile=str(cert))
            files = args.source / "backend/static/client"
            def get(name, close=True):
                expected = (files / name).read_bytes()
                data = bytearray()
                try:
                    with contextlib.closing(http.client.HTTPSConnection("127.0.0.2",gateway_port,
                                             context=context,timeout=2)) as conn:
                        conn.request("GET", "/app/" + name, headers={"Connection":"close" if close else "keep-alive"})
                        response = conn.getresponse()
                        if response.status != 200: return False,len(data)
                        while len(data) < len(expected):
                            part = response.read(min(4096, len(expected)-len(data)))
                            if not part: break
                            data.extend(part)
                        return bytes(data) == expected,len(data)
                except (OSError,http.client.HTTPException):
                    return False,len(data)
            for _ in range(40):
                ok,_ = get("index.html",False)
                if ok:break
                time.sleep(.05)
            else:raise AssertionError("Synthetic gateway readiness failed")
            ordinary = get("zxing.min.js",False)
            original = get("zxing.min.js",True)
            print("baseline keepalive",ordinary,"explicit close",original,flush=True)
            assert ordinary[0]
            apply("delete table inet bynet_gateway_lab\n"+rendered(True))
            for name,_ in CLIENT_ASSETS:
                result = get(name,True)
                assert result[0],(name,result)
            print("All 10 public assets with explicit close: PASS",flush=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _:get("zxing.min.js",True),range(16)))
            assert all(ok for ok,_ in results),results
            print("16 complete large responses with 8 concurrent workers: PASS",flush=True)
            # Direct unauthorised access to the private upstream remains denied.
            try:
                with socket.create_connection(("127.0.0.1",backend_port),timeout=.3): pass
            except TimeoutError: pass
            else:raise AssertionError("Foreign upstream UID accepted")
            gateway.terminate();gateway.wait(timeout=4)
            foreign = start([sys.executable,"-I","-B","-c",
                             f"import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);"
                             f"s.bind(('127.0.0.2',{gateway_port}));s.listen();time.sleep(4)"],foreign_uid)
            time.sleep(.2)
            assert foreign.poll() is None
            try:
                with socket.create_connection(("127.0.0.2",gateway_port),timeout=.4): pass
            except TimeoutError: pass
            else:raise AssertionError("Foreign listener accepted")
            print("Unapproved upstream UID and unrelated replacement listener blocked: PASS",flush=True)
        finally:
            for proc in reversed(children):
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=2)
            apply("delete table inet bynet_gateway_lab\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
