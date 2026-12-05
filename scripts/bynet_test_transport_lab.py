#!/usr/bin/env python3
"""TEST-only transport interop lab. No production service, account or profile.

Run as an ordinary user in an operator-created loopback-only network
namespace. All addresses, credentials and data are disposable. The server
can reach only the exact synthetic HTTP/UDP fixture. No Internet or LAN
egress, live state, public listener, persistent keys or runtime installation.
"""
import argparse
import base64
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import uuid

# Imported only after validating the namespace boundary in main.
from scripts import certificate_rotation_lab as cert
from backend.bynet import runtime

ADDR = "127.0.0.1"
TARGET = "192.0.2.10"
CLIENT_WG = "10.77.0.2"
HOST = cert.HOST
LABELS = ("TEST VLESS TLS", "TEST VLESS No TLS (isolated only)",
          "TEST Shadowsocks 2022", "TEST WireGuard")
SIZE = 2 * 1024 * 1024
BODY = bytes(range(256)) * (SIZE // 256)
SS_METHOD = "2022-blake3-aes-128-gcm"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(args, *, timeout=10):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=timeout)
    require(p.returncode == 0, "Synthetic engine command failed")
    return p.stdout


def isolation():
    require(os.geteuid() != 0, "Do not run the lab as root")
    require({n for _, n in socket.if_nameindex()} == {"lo"}, "Only isolated lo is allowed")
    for family in ("-4", "-6"):
        require(not command(["ip", family, "route", "show", "default"]).strip(),
                "Unexpected default route")
    interfaces = json.loads(command(["ip", "-j", "addr", "show", "dev", "lo"]))
    addresses = {a["local"] for item in interfaces for a in item["addr_info"]}
    require(addresses <= {ADDR, "::1", TARGET} and {ADDR, TARGET} <= addresses,
            "Unexpected namespace addresses")


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind((ADDR, 0))
        return s.getsockname()[1]


def keypair(core):
    out = command([core, "generate", "wg-keypair"]).decode()
    fields = dict(re.findall(r"^(PrivateKey|PublicKey):\s*([A-Za-z0-9+/]+={0,2})$", out, re.M))
    require(set(fields) == {"PrivateKey", "PublicKey"} and all(
        len(base64.b64decode(v, validate=True)) == 32 for v in fields.values()),
        "Synthetic keypair unavailable")
    return fields


def write(root, name, value):
    path = root / (name + ".json")
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f)
    path.chmod(0o600)
    return path


@contextlib.contextmanager
def process(args):
    p = subprocess.Popen([str(x) for x in args], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)


def ready(p, listen):
    for _ in range(60):
        require(p.poll() is None, "Synthetic service stopped")
        try:
            with socket.create_connection((ADDR, listen), timeout=.1):
                return
        except OSError:
            time.sleep(.05)
    raise RuntimeError("Synthetic service did not start")


def exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        require(part, "Unexpected test EOF")
        data += part
    return data


@contextlib.contextmanager
def fixture():
    hits = [0]
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/test":
                self.send_error(404)
                return
            hits[0] += 1
            self.send_response(200)
            self.send_header("Content-Length", str(len(BODY)))
            self.end_headers()
            try:
                self.wfile.write(BODY)
            except OSError:
                pass
        def log_message(self, *_):
            pass
    server = http.server.ThreadingHTTPServer((TARGET, 0), Handler)
    t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
    t.start()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((TARGET, 0))
    udp.settimeout(.1)
    stop = threading.Event()
    def echo():
        while not stop.is_set():
            try:
                data, peer = udp.recvfrom(2048)
                udp.sendto(data, peer)
            except socket.timeout:
                continue
            except OSError:
                return
    u = threading.Thread(target=echo, daemon=True);u.start()
    try:
        yield server.server_port, udp.getsockname()[1], hits
    finally:
        stop.set()
        udp.close()
        u.join(timeout=1)
        server.shutdown();server.server_close();t.join(timeout=1)


def server_config(settings, inbound, management, http_port, udp_port, ident, transport):
    # Reuse the production counter API shape. Replace every route with a
    # lab-only allowlist; even synthetic credentials cannot reach other sites.
    cfg = runtime.config(settings, {"slot": 0, "transport_id": ident})
    cfg["inbounds"][0] = dict(tag="device", listen=ADDR, port=inbound, **transport)
    cfg["inbounds"][1]["port"] = management
    ports = str(http_port) + "," + str(udp_port)
    cfg["routing"]["rules"] = [
        {"type":"field","inboundTag":["management"],"outboundTag":"api"},
        {"type":"field","inboundTag":["device"],"ip":[TARGET+"/32"],
         "port":ports,"outboundTag":"direct"},
        {"type":"field","network":"tcp,udp","outboundTag":"block"}]
    cfg["outbounds"][1]["settings"]["finalRules"] = [
        {"action":"allow","network":"tcp,udp","ip":[TARGET+"/32"],"port":ports}]
    return cfg


def client_config(proxy, http_port, udp_port, outbound=None, endpoint=None):
    cfg = {
        "log":{"disabled":True},
        "inbounds":[{"type":"mixed","tag":"TEST-local","listen":ADDR,"listen_port":proxy}],
        "outbounds":[outbound] if outbound is not None else [],
        "route":{"rules":[
            {"ip_cidr":[TARGET+"/32"],"port":[http_port,udp_port],
             "action":"route","outbound":"TEST-transport"},
            {"action":"reject"}],"final":"TEST-transport"}
    }
    if endpoint is not None:
        cfg["endpoints"] = [endpoint]
    return cfg


def fetch(proxy, dest_port, *, timeout=4):
    result = subprocess.run(["curl","--noproxy","","--socks5",ADDR+":"+str(proxy),
        "--connect-timeout","2","--max-time",str(timeout),"-fsS",
        "http://"+TARGET+":"+str(dest_port)+"/test"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout+2)
    return result.returncode == 0 and result.stdout == BODY


def udp_probe(proxy, udp_port):
    with socket.create_connection((ADDR,proxy),timeout=2) as control, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as data:
        control.settimeout(2);data.bind((ADDR,0));data.settimeout(2)
        control.sendall(b"\x05\x01\x00")
        require(exact(control,2)==b"\x05\x00","SOCKS negotiation failed")
        control.sendall(b"\x05\x03\x00\x01"+b"\x00"*6)
        header=exact(control,4)
        require(header[:3]==b"\x05\x00\x00","SOCKS UDP associate failed")
        if header[3]==1:
            relay=socket.inet_ntoa(exact(control,4))
        elif header[3]==3:
            relay=exact(control,exact(control,1)[0]).decode()
        else:
            raise RuntimeError("Unsupported relay")
        relay_port=struct.unpack("!H",exact(control,2))[0]
        require(relay in (ADDR,"0.0.0.0") and relay_port,"Unexpected relay")
        prefix=b"\x00\x00\x00\x01"+socket.inet_aton(TARGET)+struct.pack("!H",udp_port)
        msg=secrets.token_bytes(128)
        data.sendto(prefix+msg,(ADDR,relay_port))
        answer,_=data.recvfrom(2048)
        return answer==prefix+msg


def cases(core, sp, ident, trust, server_cert):
    key,leaf=server_cert
    vless={"type":"vless","tag":"TEST-transport","server":ADDR,
           "server_port":sp,"uuid":ident,"packet_encoding":"xudp"}
    vless_in={"protocol":"vless","settings":{"clients":[
        {"id":ident,"email":runtime.EMAIL,"level":0}],"decryption":"none"}}
    tls_client=dict(vless,tls={"enabled":True,"server_name":HOST,
        "certificate":trust.read_text(),"insecure":False,"min_version":"1.2"})
    tls_server=dict(vless_in,streamSettings={"network":"tcp","security":"tls",
        "tlsSettings":{"minVersion":"1.2","certificates":[
        {"certificateFile":str(leaf),"keyFile":str(key)}]}})
    yield LABELS[0],tls_server,tls_client,None,dict(tls_client,uuid=str(uuid.uuid4())),None
    plain=dict(vless_in,streamSettings={"network":"tcp","security":"none"})
    yield LABELS[1],plain,vless,None,dict(vless,uuid=str(uuid.uuid4())),None
    password=base64.b64encode(secrets.token_bytes(16)).decode()
    ss_server={"protocol":"shadowsocks","settings":{"method":SS_METHOD,
        "password":password,"network":"tcp,udp","email":runtime.EMAIL,"level":0}}
    ss_client={"type":"shadowsocks","tag":"TEST-transport","server":ADDR,
        "server_port":sp,"method":SS_METHOD,"password":password}
    yield LABELS[2],ss_server,ss_client,None,dict(ss_client,
        password=base64.b64encode(secrets.token_bytes(16)).decode()),None
    server,client,bad=keypair(core),keypair(core),keypair(core)
    wg_server={"protocol":"wireguard","settings":{"secretKey":server["PrivateKey"],
        "mtu":1280,"peers":[{"publicKey":client["PublicKey"],
        "allowedIPs":[CLIENT_WG+"/32"],"email":runtime.EMAIL,"level":0}]}}
    wg={"type":"wireguard","tag":"TEST-transport","system":False,"mtu":1280,
        "address":[CLIENT_WG+"/32"],"private_key":client["PrivateKey"],
        "peers":[{"address":ADDR,"port":sp,"public_key":server["PublicKey"],
        "allowed_ips":[TARGET+"/32"]}]}
    yield LABELS[3],wg_server,None,wg,None,dict(wg,private_key=bad["PrivateKey"])


def main():
    isolation()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xray",type=Path)
    parser.add_argument("sing_box",type=Path)
    parser.add_argument("--case",choices=("TEST-all","TEST-vless-tls","TEST-vless-no-tls","TEST-shadowsocks","TEST-wireguard"),default="TEST-all")
    args=parser.parse_args()
    xray,core=args.xray.resolve(),args.sing_box.resolve()
    chosen={"TEST-vless-tls":0,"TEST-vless-no-tls":1,"TEST-shadowsocks":2,"TEST-wireguard":3}.get(args.case)
    require(command([xray,"version"]).startswith(b"Xray 26.11.9"),"Wrong Xray version")
    require(command([core,"version"]).startswith(b"sing-box version 1.14.7"),"Wrong Sing-Box version")
    os.umask(0o077)
    results=[]
    with tempfile.TemporaryDirectory(prefix="bynet-transport-test-") as directory, fixture() as (hp,up,hits):
        root=Path(directory)
        issuer=cert.ca(root,"test-ca");pair=cert.leaf(root,"test-leaf",issuer)
        require(cert.valid(pair,issuer[1]),"Synthetic TLS certificate failed")
        ident=str(uuid.uuid4())
        # All engines in the same isolated namespace; distinct ports.
        sp,mp=port(),port()
        while mp==sp:mp=port()
        settings=SimpleNamespace(server=ADDR,port_start=sp,api_port_start=mp,
            certificate_file=str(pair[1]),key_file=str(pair[0]))
        for index,(name,inbound,outbound,endpoint,wrong,bad_endpoint) in enumerate(cases(core,sp,ident,issuer[1],pair)):
            if chosen is not None and index!=chosen:
                continue
            report={"name":name}
            phase="configuration"
            try:
                cfg=server_config(settings,sp,mp,hp,up,ident,inbound)
                sf=write(root,"server-"+str(index),cfg)
                command([xray,"run","-test","-config",sf])
                proxy=port()
                while proxy in (sp,mp):proxy=port()
                cfg=client_config(proxy,hp,up,outbound,endpoint)
                cf=write(root,"client-"+str(index),cfg)
                command([core,"check","-c",cf])
                # Verify both mobile TUN schema variants using synthetic
                # endpoints, not files that could be mistaken for live VPNs.
                for mobile in ("android","ios"):
                    m=json.loads(json.dumps(cfg))
                    m["inbounds"]=[{"type":"tun","tag":"TEST-tun",
                        "address":["172.19.0.1/30"],"mtu":1280,"auto_route":True}]
                    if mobile=="android":m["route"]["auto_detect_interface"]=True
                    command([core,"check","-c",write(root,f"{mobile}-{index}",m)])
                report["core_config"]="pass"
                phase="startup"
                with process([xray,"run","-config",sf]) as server:
                    ready(server,mp)
                    with process([core,"run","-c",cf]) as client:
                        ready(client,proxy)
                        phase="data"
                        times=[]
                        for _ in range(3):
                            start=time.monotonic()
                            require(fetch(proxy,hp),"Synthetic TCP transfer failed")
                            times.append(time.monotonic()-start)
                        report["tcp"]="pass"
                        report["median_local_mbps"]=round(SIZE*8/statistics.median(times)/1e6,2)
                        try:report["udp"]="pass" if udp_probe(proxy,up) else "failed"
                        except (OSError,RuntimeError):report["udp"]="failed"
                        phase="accounting"
                        try:
                            counters=runtime.stats(str(xray),mp)
                            report["stats_positive"]=bool(counters[0]>0 and counters[1]>=3*SIZE)
                        except Exception:
                            report["stats_positive"]=False
                    phase="wrong credential"
                    bad=client_config(proxy,hp,up,wrong,bad_endpoint)
                    bf=write(root,"invalid-"+str(index),bad);command([core,"check","-c",bf])
                    before=hits[0]
                    with process([core,"run","-c",bf]) as rejected:
                        ready(rejected,proxy)
                        report["wrong_credential_rejected"]=not fetch(proxy,hp,timeout=2) and hits[0]==before
                    phase="positive control"
                    with process([core,"run","-c",cf]) as good:
                        ready(good,proxy)
                        require(fetch(proxy,hp),"Positive control failed")
            except Exception:
                report["failure_phase"]=phase
            results.append(report)
            print(json.dumps(report),flush=True)
    isolation()
    print("Synthetic namespace cleanup complete; no live profile, WAN or mobile test.",flush=True)
    return 0 if results and all(r.get("core_config")=="pass" and r.get("tcp")=="pass"
                                and r.get("udp")=="pass" and r.get("stats_positive")
                                and r.get("wrong_credential_rejected")
                                and not r.get("failure_phase") for r in results) else 1


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError,OSError,subprocess.SubprocessError):
        print("TEST lab stopped by a bounded safety/configuration check",file=sys.stderr)
        raise SystemExit(2)
