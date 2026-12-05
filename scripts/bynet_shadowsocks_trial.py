#!/usr/bin/env python3
"""Independent, bounded TEST Shadowsocks 2022 worker candidate.

The only executable mode is an isolated-namespace acceptance lab. Pure
renderers also describe the proposed public test profile and worker. Nothing
here installs units, modifies the host firewall or creates live credentials.
Public activation requires the separately reviewed ingress/egress gate.
"""
import base64
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

NAME = "TEST - Shadowsocks 2022"
METHOD = "2022-blake3-aes-128-gcm"
PORT = 21580
STATS_PORT = 21581
MAX_BYTES = 100_000_000_000
MAX_SECONDS = 30 * 86400
USER = "shadowsocks-test@bynet.invalid"
DENIED = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
          "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
          "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
          "224.0.0.0/4", "240.0.0.0/4", "::/0")
LAB_TARGET = "192.0.2.10"


def need(condition, message="Invalid TEST trial configuration"):
    if not condition:
        raise ValueError(message)


def password(value):
    need(type(value) is str and re.fullmatch(r"[A-Za-z0-9+/]{22}==", value) is not None)
    raw = base64.b64decode(value, validate=True)
    need(len(raw) == 16 and base64.b64encode(raw).decode() == value)
    return value


def ipv4(value, *, public):
    need(type(value) is str)
    addr = ipaddress.IPv4Address(value)
    need(str(addr) == value)
    if public:
        need(addr.is_global and not addr.is_multicast and not addr.is_reserved)
        need(not any(addr in ipaddress.ip_network(n) for n in DENIED if ":" not in n))
    else:
        need(any(addr in ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
        need(int(addr) & 255 not in (0, 255))
    return str(addr)


def _server(listen, secret, public, *, listen_port=PORT, stats_port=STATS_PORT, lab_ports=()):
    password(secret)
    need(type(listen_port) is int and type(stats_port) is int and
         1024 <= listen_port <= 65535 and 1024 <= stats_port <= 65535 and listen_port != stats_port)
    rules = [{"type":"field","inboundTag":["management"],"outboundTag":"api"}]
    freedom = {"domainStrategy":"UseIPv4"}
    if lab_ports:
        need(listen == "127.0.0.1" and public == LAB_TARGET and
             all(type(n) is int and 1024 <= n <= 65535 for n in lab_ports))
        ports = ",".join(map(str,lab_ports))
        rules.append({"type":"field","inboundTag":["TEST"],"ip":[LAB_TARGET+"/32"],
                      "port":ports,"outboundTag":"direct"})
        freedom["finalRules"] = [{"action":"allow","network":"tcp,udp",
                                  "ip":[LAB_TARGET+"/32"],"port":ports}]
    else:
        listen = ipv4(listen, public=False)
        public = ipv4(public, public=True)
        rules.extend([
            {"type":"field","inboundTag":["TEST"],"domain":["regexp:.*"],"outboundTag":"block"},
            {"type":"field","inboundTag":["TEST"],"ip":list(DENIED)+[public+"/32"],"outboundTag":"block"},
            {"type":"field","inboundTag":["TEST"],"ip":["0.0.0.0/0"],"outboundTag":"direct"}])
    rules.append({"type":"field","network":"tcp,udp","outboundTag":"block"})
    return {
        "log":{"loglevel":"none"},
        "api":{"tag":"api","services":["StatsService"]}, "stats":{},
        "policy":{"levels":{"0":{"statsUserUplink":True,"statsUserDownlink":True}}},
        "inbounds":[{"tag":"TEST","listen":listen,"port":listen_port,"protocol":"shadowsocks",
                     "settings":{"method":METHOD,"password":secret,"network":"tcp,udp",
                                 "email":USER,"level":0}},
                    {"tag":"management","listen":"127.0.0.1","port":stats_port,
                     "protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],
        "outbounds":[{"tag":"block","protocol":"blackhole"},
                     {"tag":"direct","protocol":"freedom","settings":freedom}],
        "routing":{"domainStrategy":"AsIs","rules":rules}}


def server_config(listen, secret, public):
    """Pure candidate renderer; does not authorize or start a listener."""
    return _server(listen,secret,public)


def mobile_profile(public,secret,platform):
    """Pure native Sing-Box candidate, no live profile delivery."""
    public = ipv4(public,public=True);password(secret)
    need(platform in ("android","ios"))
    profile = {
        "log":{"disabled":True},
        "dns":{"servers":[{"type":"https","tag":"dns-tunnel","server":"1.1.1.1",
                 "server_port":443,"path":"/dns-query",
                 "tls":{"enabled":True,"server_name":"cloudflare-dns.com","insecure":False},
                 "detour":"TEST-shadowsocks"}],"final":"dns-tunnel","strategy":"ipv4_only"},
        "inbounds":[{"type":"tun","tag":"TEST-tun",
                     "address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"mtu":1280,"auto_route":True}],
        "outbounds":[{"type":"shadowsocks","tag":"TEST-shadowsocks","server":public,
                      "server_port":PORT,"method":METHOD,"password":secret}],
        "route":{"rules":[{"port":53,"action":"hijack-dns"},{"ip_version":6,"action":"reject"},
                          {"action":"resolve","server":"dns-tunnel","strategy":"ipv4_only"},
                          {"ip_is_private":True,"action":"reject"},
                          {"ip_cidr":[public+"/32"],"action":"reject"}],
                 "final":"TEST-shadowsocks"}}
    if platform=="android":
        profile["route"]["auto_detect_interface"]=True
    return profile


def trial_firewall_plan(listen,public,uid,interface):
    """Separate table, deny-only initial WAN lease, no installed policy.

    Only an independently validated monitor may supply a short readiness
    element and retained home-address set. Do not apply this template as an
    operational forwarding authorization.
    """
    listen=ipv4(listen,public=False);public=ipv4(public,public=True)
    need(type(uid) is int and 100<=uid<2**32-1 and uid not in (65534,65535))
    need(type(interface) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}",interface) and interface!="lo")
    t="inet bynet_test_ss"
    nets=", ".join(n for n in DENIED if ":" not in n)
    lines=[
        "# Candidate only; a separately approved WAN guard must enable egress.",
        f"create table {t}",
        f"add set {t} blocked {{ type ipv4_addr; flags interval; elements = {{ {nets} }}; }}",
        f"add set {t} home {{ type ipv4_addr; size 128; elements = {{ {public} }}; }}",
        f"add set {t} ready {{ type ifname; flags timeout; size 1; }}",
        f"add chain {t} input {{ type filter hook input priority -10; policy accept; }}",
        f"add chain {t} output {{ type filter hook output priority -10; policy accept; }}",
        f"add chain {t} trial_out",
        f'add rule {t} input iifname "{interface}" iifname @ready ip daddr {listen} meta l4proto {{ tcp, udp }} th dport {PORT} ct state {{ new, established }} accept',
        f"add rule {t} input meta l4proto {{ tcp, udp }} th dport {PORT} ct direction original drop",
        f'add rule {t} input iifname "lo" ip daddr 127.0.0.1 tcp dport {STATS_PORT} accept',
        f"add rule {t} input meta l4proto {{ tcp, udp }} th dport {STATS_PORT} ct direction original drop",
        f'add rule {t} output oifname "lo" ip daddr 127.0.0.1 tcp dport {STATS_PORT} meta skuid != {uid} drop',
        f'add rule {t} output ip saddr {listen} meta l4proto {{ tcp, udp }} th sport {PORT} ct direction reply meta skuid != {uid} drop',
        f"add rule {t} output meta skuid {uid} jump trial_out",
        f"add rule {t} trial_out meta nfproto ipv6 drop",
        f'add rule {t} trial_out oifname "lo" ip daddr 127.0.0.1 tcp dport {STATS_PORT} ct state {{ new, established }} accept',
        f'add rule {t} trial_out oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {STATS_PORT} ct direction reply ct state established accept',
        f'add rule {t} trial_out oifname "{interface}" oifname @ready ip saddr {listen} meta l4proto {{ tcp, udp }} th sport {PORT} ct direction reply ct state established accept',
        f"add rule {t} trial_out ip daddr @blocked drop",
        f"add rule {t} trial_out ip daddr @home drop",
        f'add rule {t} trial_out meta nfproto ipv4 oifname "{interface}" oifname @ready ct state {{ new, established }} accept',
        f"add rule {t} trial_out drop"]
    return "\n".join(lines)+"\n"


def stats(binary,port,*,run_as=None):
    """Strictly parse only the dedicated synthetic/trial user counters."""
    result=subprocess.run([str(binary),"api","statsquery","--server=127.0.0.1:"+str(port),
                           "-pattern","user>>>","-reset=false"],
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=1,**(run_as or {}))
    need(result.returncode==0 and len(result.stdout)<=65536,"TEST statistics unavailable")
    value=json.loads(result.stdout)
    need(type(value) is dict and set(value)<={"stat"})
    entries=value.get("stat",[])
    need(type(entries) is list and len(entries)<=2)
    result={}
    for entry in entries:
        need(type(entry) is dict and set(entry)<={"name","value"})
        name=entry.get("name")
        need(name in ("user>>>"+USER+">>>traffic>>>uplink","user>>>"+USER+">>>traffic>>>downlink") and name not in result)
        raw=entry.get("value",0)
        need(type(raw) is int or (type(raw) is str and re.fullmatch(r"[0-9]{1,19}",raw) is not None))
        v=int(raw);need(0<=v<=2**60)
        result[name]=v
    return tuple(result.get("user>>>"+USER+">>>traffic>>>"+d,0) for d in ("uplink","downlink"))


class Limit:
    """One-use monotonic time and measured-byte limits, no renew/restart."""
    def __init__(self,quota=MAX_BYTES,seconds=MAX_SECONDS,clock=time.monotonic):
        need(type(quota) is int and 0<quota<=MAX_BYTES and type(seconds) is int and 0<seconds<=MAX_SECONDS)
        self.quota=quota;self.clock=clock;self.deadline=clock()+seconds
        self.last=(0,0);self.reason=None

    def capture(self,counters):
        # Even a terminal trial may record a last nondecreasing observation.
        # This never reopens an exhausted policy or resets a counter.
        if (type(counters) is not tuple or len(counters)!=2 or
                any(type(n) is not int or n<old or n>2**60 for n,old in zip(counters,self.last))):
            return False
        self.last=counters
        return True

    def observe(self,counters):
        if self.reason:
            return False
        if not self.capture(counters):
            self.reason="stats_failure"
            return False
        if self.clock()>=self.deadline:
            self.reason="time_limit"
            return False
        if sum(counters)>=self.quota:
            self.reason="byte_limit"
            return False
        return True

    def fail(self):
        if self.reason is None:self.reason="stats_failure"


@contextlib.contextmanager
def worker(binary,config,folder):
    """Actual process ownership and bounded cleanup. Lab-only caller."""
    path=Path(folder)/"server.json"
    with path.open("x",encoding="utf-8") as f:json.dump(config,f)
    path.chmod(0o600)
    validation=subprocess.run([str(binary),"run","-test","-config",str(path)],
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
    need(validation.returncode==0,"TEST worker configuration rejected")
    p=subprocess.Popen([str(binary),"run","-config",str(path)],stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:yield p
    finally:
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=3)
            except subprocess.TimeoutExpired:p.kill();p.wait(timeout=3)


def isolated_lab():
    need(os.geteuid()!=0,"TEST lab must run unprivileged")
    need({name for _,name in socket.if_nameindex()}=={"lo"},"TEST lab needs only lo")
    for fam in ("-4","-6"):
        out=subprocess.check_output(["ip",fam,"route","show","default"],timeout=3)
        need(not out.strip(),"TEST lab must not have a default route")
    info=json.loads(subprocess.check_output(["ip","-j","addr","show","dev","lo"],timeout=3))
    addresses={a["local"] for item in info for a in item["addr_info"]}
    need(addresses<={"127.0.0.1","::1",LAB_TARGET} and LAB_TARGET in addresses,
         "Unexpected TEST lab addresses")

def terminate(process):
    if process.poll() is None:
        process.terminate()
        try:process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill();process.wait(timeout=3)


def supervise(binary,process,port,limit,stop,ready,reader=stats):
    """Stop only this owned trial process on expiry, quota or bad telemetry.

    A short startup allowance is solely for initializing the local stats API.
    No successful observation extends the original monotonic deadline.
    """
    started=time.monotonic()
    try:
        while not stop.is_set() and process.poll() is None:
            if limit.clock()>=limit.deadline:
                limit.reason="time_limit"
                break
            try:
                counters=reader(binary,port)
            except Exception:
                if not ready.is_set() and time.monotonic()-started<2:
                    stop.wait(.05)
                    continue
                limit.fail()
                break
            if not limit.observe(counters):
                break
            ready.set()
            stop.wait(.15)
        if not stop.is_set() and limit.reason is None:
            limit.fail()
    finally:
        terminate(process)


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def _fetch(port,target_port,size,timeout=3):
    def exact(sock,n):
        data=b""
        while len(data)<n:
            part=sock.recv(n-len(data))
            if not part:raise OSError("TEST EOF")
            data+=part
        return data
    try:
        with socket.create_connection(("127.0.0.1",port),timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")
            need(exact(s,2)==b"\x05\x00")
            import struct
            s.sendall(b"\x05\x01\x00\x01"+socket.inet_aton(LAB_TARGET)+struct.pack("!H",target_port))
            h=exact(s,4)
            need(h[:3]==b"\x05\x00\x00")
            if h[3]==1:exact(s,4)
            elif h[3]==3:exact(s,exact(s,1)[0])
            elif h[3]==4:exact(s,16)
            else:raise OSError("TEST SOCKS address")
            exact(s,2)
            s.sendall(("GET /"+str(size)+" HTTP/1.1\r\nHost: test.invalid\r\nConnection: close\r\n\r\n").encode())
            data=b""
            while len(data)<size+4096:
                chunk=s.recv(65536)
                if not chunk:break
                data+=chunk
            return data.split(b"\r\n\r\n",1)[-1]==b"x"*size and data.startswith(b"HTTP/1.")
    except (OSError,ValueError):
        return False


def _wait_client(process,port):
    end=time.monotonic()+3
    while time.monotonic()<end and process.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=.1):
                return
        except OSError:
            time.sleep(.05)
    raise RuntimeError("Synthetic client not ready")


def lab(binary):
    import http.server
    import threading
    import secrets
    isolated_lab()
    binary=Path(binary).resolve()
    v=subprocess.run([str(binary),"version"],capture_output=True,timeout=5)
    need(v.returncode==0 and v.stdout.startswith(b"Xray 26.11.9"),"Wrong pinned engine")
    os.umask(0o077)
    hits=[0]
    class Fixture(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in ("/4096","/2097152"):
                self.send_error(404);return
            size=int(self.path[1:])
            hits[0]+=1
            self.send_response(200);self.send_header("Content-Length",str(size));self.end_headers()
            try:self.wfile.write(b"x"*size)
            except OSError:pass
        def log_message(self,*_):pass
    target=http.server.ThreadingHTTPServer((LAB_TARGET,0),Fixture)
    hp=target.server_port
    th=threading.Thread(target=target.serve_forever,kwargs={"poll_interval":.05},daemon=True);th.start()
    try:
        with tempfile.TemporaryDirectory(prefix="bynet-ss-bounded-") as tmp:
            root=Path(tmp)
            for reason,quota,seconds in (("byte_limit",1_000_000,20),("time_limit",MAX_BYTES,3),("stats_failure",MAX_BYTES,15)):
                case=root/reason;case.mkdir(mode=0o700)
                sp,mp,cp=(_port() for _ in range(3))
                need(len({sp,mp,cp})==3,"Synthetic port collision")
                secret=base64.b64encode(secrets.token_bytes(16)).decode()
                cfg=_server("127.0.0.1",secret,LAB_TARGET,listen_port=sp,stats_port=mp,lab_ports=(hp,))
                client={"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":cp,"protocol":"socks","settings":{"auth":"noauth"}}],
                        "outbounds":[{"tag":"TEST","protocol":"shadowsocks","settings":{"servers":[{"address":"127.0.0.1","port":sp,"method":METHOD,"password":secret}]}},{"tag":"block","protocol":"blackhole"}],
                        "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":[LAB_TARGET+"/32"],"port":str(hp),"outboundTag":"TEST"},{"type":"field","network":"tcp,udp","outboundTag":"block"}]}}
                cf=case/"client.json"
                with cf.open("x",encoding="utf-8") as f:json.dump(client,f)
                check=subprocess.run([str(binary),"run","-test","-config",str(cf)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
                need(check.returncode==0,"Synthetic client config failed")
                stop=threading.Event();ready=threading.Event();inject=threading.Event()
                limit=Limit(quota,seconds)
                def reader(b,p):
                    if inject.is_set():raise ValueError("Synthetic telemetry failure")
                    return stats(b,p)
                with worker(binary,cfg,case) as server:
                    monitor=threading.Thread(target=supervise,args=(binary,server,mp,limit,stop,ready,reader),daemon=True)
                    monitor.start()
                    cp_process=None
                    try:
                        need(ready.wait(2.5) and server.poll() is None,"TEST stats not ready")
                        cp_process=subprocess.Popen([str(binary),"run","-config",str(cf)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                        _wait_client(cp_process,cp)
                        need(_fetch(cp,hp,4096),"TEST positive control failed")
                        if reason=="byte_limit":
                            _fetch(cp,hp,2097152)
                        elif reason=="stats_failure":
                            inject.set()
                        monitor.join(timeout=seconds+3)
                        need(not monitor.is_alive() and limit.reason==reason and server.poll() is not None,"TEST cutoff failed")
                        before=hits[0]
                        need(not _fetch(cp,hp,4096,timeout=1) and hits[0]==before,"TEST continued after cutoff")
                        print(json.dumps({"case":reason,"cutoff":"pass","closed_process":True,
                                          "measured_bytes":sum(limit.last),"fresh_request_rejected":True}),flush=True)
                    finally:
                        stop.set()
                        if cp_process is not None:terminate(cp_process)
                        monitor.join(timeout=5)
                        need(not monitor.is_alive(),"TEST monitor cleanup failed")
    finally:
        target.shutdown();target.server_close();th.join(timeout=1)
    isolated_lab()
    print("Independent bounded Shadowsocks TEST lab: PASS (no WAN access).",flush=True)


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab",action="store_true",required=True)
    parser.add_argument("--xray",type=Path,required=True)
    args=parser.parse_args()
    try:lab(args.xray)
    except Exception:
        print("TEST lab failed closed; no operational service changed.",flush=True)
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
