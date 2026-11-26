#!/usr/bin/env python3
"""Disposable loopback-only REALITY compatibility test using a self-owned TLS target.

Runs as an ordinary user; generates ephemeral keys; never binds to LAN/WAN,
changes host trust, prints credentials, or modifies existing services.
Not a production/mobile acceptance test.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import uuid

XRAY = "/usr/local/bin/xray"
NAME = "familyvpn-lab.invalid"

def run(args, timeout=15):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {p.returncode}")
    return p.stdout

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def wait(p, n):
    for _ in range(60):
        if p.poll() is not None:
            raise RuntimeError("temporary listener terminated")
        try:
            with socket.create_connection(("127.0.0.1", n), timeout=.2):
                return
        except OSError:
            time.sleep(.1)
    raise RuntimeError("temporary listener not ready")

@contextlib.contextmanager
def process(args, n):
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait(p, n)
        yield
    finally:
        p.terminate()
        try:
            p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

@contextlib.contextmanager
def xray(root, label, config, n):
    f = root / (label + ".json")
    f.write_text(json.dumps(config))
    f.chmod(0o600)
    run([XRAY, "run", "-test", "-config", str(f)])
    with process([XRAY, "run", "-config", str(f)], n):
        yield

def fetch(n):
    return subprocess.run(["curl", "--noproxy", "", "--socks5-hostname",
                           f"127.0.0.1:{n}", "-fsS", "--connect-timeout", "3",
                           "--max-time", "7", "-o", "/dev/null", "-w", "%{http_code}",
                           "https://example.com"], capture_output=True, text=True, timeout=10)

def read_exact(s,n):
    out=b""
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b:
            raise RuntimeError("SOCKS EOF")
        out+=b
    return out

def dns(n):
    with socket.create_connection(("127.0.0.1",n),timeout=5) as c, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
        c.settimeout(5)
        c.sendall(b"\x05\x01\x00")
        assert read_exact(c,2)==b"\x05\x00"
        c.sendall(b"\x05\x03\x00\x01"+b"\0"*6)
        h=read_exact(c,4)
        assert h==b"\x05\x00\x00\x01"
        addr=socket.inet_ntoa(read_exact(c,4))
        rp=struct.unpack("!H",read_exact(c,2))[0]
        assert addr in ("0.0.0.0","127.0.0.1")
        token=secrets.token_bytes(2)
        query=token+b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"+b"\x07example\x03com\x00\x00\x01\x00\x01"
        resolver=socket.inet_aton("1.1.1.1")
        u.settimeout(7)
        u.sendto(b"\x00\x00\x00\x01"+resolver+struct.pack("!H",53)+query,("127.0.0.1",rp))
        pkt,peer=u.recvfrom(4096)
        assert peer[0]=="127.0.0.1" and pkt[:10]==b"\x00\x00\x00\x01"+resolver+struct.pack("!H",53)
        data=pkt[10:]
        assert len(data)>=12 and data[:2]==token
        flags,qd,answers=struct.unpack("!HHH",data[2:8])
        assert flags&0x8000 and flags&0xf==0 and qd==1 and answers>=1

def keys():
    result=run([XRAY,"x25519"])
    values={}
    for line in result.splitlines():
        if ":" in line:
            k,v=line.split(":",1)
            values[re.sub(r"[^a-z]","",k.lower())]=v.strip()
    private=values.get("privatekey")
    public=values.get("passwordpublickey") or values.get("password") or values.get("publickey")
    if not private or not public or not all(re.fullmatch(r"[A-Za-z0-9_-]{43}",x) for x in (private,public)):
        raise RuntimeError("unsupported Xray key output format")
    return private,public

def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="familyvpn-reality-lab-") as d:
        root=Path(d)
        key,cert=root/"target.key",root/"target.crt"
        run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
             "-subj","/CN="+NAME,"-addext","subjectAltName=DNS:"+NAME,
             "-keyout",str(key),"-out",str(cert)])
        target,server=port(),port()
        priv,pub=keys()
        _,bad_pub=keys()
        ident=str(uuid.uuid4())
        short=secrets.token_hex(8)
        cfg={"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":server,"protocol":"vless",
             "settings":{"clients":[{"id":ident}],"decryption":"none"},
             "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                "show":False,"target":f"127.0.0.1:{target}","serverNames":[NAME],"privateKey":priv,"shortIds":[short]}}}],
             "outbounds":[{"protocol":"freedom"}]}
        def client(n,key=pub,uid=ident,tag=short):
            return {"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":n,
                "protocol":"socks","settings":{"auth":"noauth","udp":True}}],
                "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":server,
                "users":[{"id":uid,"encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality",
                "realitySettings":{"fingerprint":"chrome","serverName":NAME,"password":key,"shortId":tag}}}]}
        with process(["openssl","s_server","-accept",f"127.0.0.1:{target}","-cert",str(cert),
                      "-key",str(key),"-tls1_3","-www","-alpn","http/1.1"],target):
            # Prove the local target has TLS 1.3 before testing the proxy.
            ctx=ssl.create_default_context(cafile=str(cert))
            with socket.create_connection(("127.0.0.1",target),timeout=3) as sock, ctx.wrap_socket(sock,server_hostname=NAME) as tls:
                assert tls.version()=="TLSv1.3"
            print("controlled_local_TLS_target: PASS",flush=True)
            with xray(root,"server",cfg,server):
                n=port()
                with xray(root,"valid",client(n),n):
                    r=fetch(n)
                    assert r.returncode==0 and r.stdout=="200","authenticated REALITY HTTPS failed"
                    print("REALITY_authenticated_TCP: PASS",flush=True)
                    dns(n)
                    print("REALITY_UDP_DNS: PASS",flush=True)
                for label,kw in [("unknown_id",{"uid":str(uuid.uuid4())}),
                                 ("wrong_key",{"key":bad_pub}),("wrong_short_id",{"tag":secrets.token_hex(8)})]:
                    n=port()
                    with xray(root,label,client(n,**kw),n):
                        assert fetch(n).returncode!=0,label
                        print(label+"_rejected: PASS",flush=True)
    print("REALITY_LOOPBACK_LAB: PASS; not mobile/WAN acceptance",flush=True)

if __name__=="__main__":
    main()
