#!/usr/bin/env python3
"""Verify the installed private stage using transient loopback client processes.

No secrets or operational endpoint values are printed. Does not edit the
permanent stage, host firewall, routes, or trust store. Root required on Pi.
"""
import contextlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid

P = Path("/etc/familyvpn-stage")
X = "/usr/local/bin/xray"

def run(args, timeout=12):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

@contextlib.contextmanager
def client(profile, d, label, *, user_id=None, hostname=None, ca=None):
    p = port()
    cfg = {"log":{"loglevel":"none"},
           "inbounds":[{"listen":"127.0.0.1","port":p,"protocol":"socks",
             "settings":{"auth":"noauth","udp":True}}],
           "outbounds":[{"protocol":"vless","settings":{"vnext":[
             {"address":profile["address"],"port":profile["port"],
              "users":[{"id":user_id or profile["id"],"encryption":"none"}]}]},
             "streamSettings":{"network":"tcp","security":"tls",
               "tlsSettings":{"minVersion":"1.2",
                 "serverName":hostname or profile["serverName"],
                 "certificates":[{"usage":"verify","certificateFile":str(ca or P/"ca.crt")}]}}}]}
    f = Path(d)/f"{label}.json"
    f.write_text(json.dumps(cfg)); f.chmod(0o600)
    assert run([X,"run","-test","-config",str(f)]).returncode==0,"client config rejected"
    q = subprocess.Popen([X,"run","-config",str(f)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            assert q.poll() is None, "temporary client terminated"
            try:
                with socket.create_connection(("127.0.0.1",p),timeout=.2): break
            except OSError:time.sleep(.1)
        else:raise RuntimeError("client not ready")
        yield p
    finally:
        q.terminate()
        try:q.wait(timeout=4)
        except subprocess.TimeoutExpired:q.kill();q.wait()

def fetch(p, url):
    return run(["curl","--noproxy","","--socks5-hostname",f"127.0.0.1:{p}",
                "-fsS","--connect-timeout","3","--max-time","6","-o","/dev/null","-w","%{http_code}",url],8)

def recvn(s, n):
    out=b""
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b:raise RuntimeError("unexpected SOCKS EOF")
        out+=b
    return out

def udp_dns(proxy):
    # A standard DNS query over a SOCKS5 UDP associate. No direct fallback.
    with socket.create_connection(("127.0.0.1",proxy),timeout=4) as c, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
        c.settimeout(5)
        c.sendall(b"\x05\x01\x00")
        assert recvn(c,2)==b"\x05\x00"
        c.sendall(b"\x05\x03\x00\x01"+b"\0"*6)
        h=recvn(c,4)
        assert h[:3]==b"\x05\x00\x00"
        if h[3]==1: addr=socket.inet_ntoa(recvn(c,4))
        elif h[3]==3:addr=recvn(c,recvn(c,1)[0]).decode()
        else:raise RuntimeError("unexpected SOCKS UDP address type")
        rp=struct.unpack("!H",recvn(c,2))[0]
        if addr=="0.0.0.0":addr="127.0.0.1"
        assert ipaddress.ip_address(addr).is_loopback,"non-loopback UDP relay"
        tx=os.urandom(2)
        query=tx+b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"+b"\x07example\x03com\x00\x00\x01\x00\x01"
        u.settimeout(7)
        u.sendto(b"\x00\x00\x00\x01"+socket.inet_aton("1.1.1.1")+struct.pack("!H",53)+query,(addr,rp))
        reply,source=u.recvfrom(4096)
        assert source[0]==addr
        assert reply[:4]==b"\x00\x00\x00\x01" and reply[4:8]==socket.inet_aton("1.1.1.1")
        assert reply[8:10]==struct.pack("!H",53)
        data=reply[10:]
        assert len(data)>=12 and data[:2]==tx
        flags,qd,answers=struct.unpack("!HHH",data[2:8])
        assert flags&0x8000 and flags&0xf==0 and qd==1 and answers>=1

def main():
    assert os.geteuid()==0
    os.umask(0o077)
    assert run(["systemctl","is-active","familyvpn-stage.service"]).returncode==0
    assert run(["systemctl","is-active","familyvpn-stage-firewall.service"]).returncode==0
    assert run(["nft","list","table","inet","familyvpn_stage"]).returncode==0
    profile=json.loads((P/"owner-test.json").read_text())
    hits=[]
    class Canary(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(True);self.send_response(200);self.end_headers();self.wfile.write(b"canary")
        def log_message(self,*args):pass
    canary=http.server.ThreadingHTTPServer(("127.0.0.1",0),Canary)
    th=threading.Thread(target=canary.serve_forever,daemon=True);th.start()
    url=f"http://127.0.0.1:{canary.server_port}/"
    try:
        assert run(["curl","--noproxy","*","-fsS","--max-time","3","-o","/dev/null",url]).returncode==0 and len(hits)==1
        print("local_canary_baseline: PASS",flush=True)
        # Exercise the kernel-level policy independently of the proxy.
        assert run(["runuser","-u","xray","--","curl","--noproxy","*","-fsS","--max-time","3","-o","/dev/null",url]).returncode!=0
        assert len(hits)==1
        print("host_egress_policy_blocks_service_UID_private_IPv4: PASS",flush=True)
        with tempfile.TemporaryDirectory(prefix="familyvpn-stage-test-") as d:
            with client(profile,d,"valid") as p:
                r=fetch(p,"https://example.com")
                assert r.returncode==0 and r.stdout=="200","authenticated HTTPS failed"
                print("active_stage_authenticated_TLS_TCP: PASS",flush=True)
                udp_dns(p)
                print("active_stage_VLESS_UDP_DNS: PASS",flush=True)
                assert fetch(p,url).returncode!=0 and len(hits)==1
                print("active_stage_private_IPv4_canary_rejected: PASS",flush=True)
            with client(profile,d,"invalid-id",user_id=str(uuid.uuid4())) as p:
                assert fetch(p,"https://example.com").returncode!=0
                print("invalid_client_rejected: PASS",flush=True)
            with client(profile,d,"invalid-host",hostname="wrong-stage.invalid") as p:
                assert fetch(p,"https://example.com").returncode!=0
                print("wrong_TLS_hostname_rejected: PASS",flush=True)
    finally:
        canary.shutdown();canary.server_close();th.join(timeout=2)
    print("PRIVATE_STAGE_TEST: PASS (local host; not mobile or WAN acceptance)",flush=True)

if __name__=="__main__":main()
