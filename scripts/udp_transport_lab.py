#!/usr/bin/env python3
"""Disposable UDP transport/reconnect experiment in a loopback-only netns.

Non-root inside an operator-created isolated network namespace containing
only lo, with a synthetic local IPv4 alias. The echo endpoint inserts deterministic response delay/loss; this is
application impairment, not network loss, VoIP, throughput or carrier testing.
No real profile, credential, service or public Internet route is used.
"""
import contextlib
import json
import sys
import os
from pathlib import Path
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time
import uuid

from certificate_rotation_lab import ca, leaf, valid, server_config, require, HOST
from xray_loopback_lab import xray, unused_port

ADDR = "127.0.0.1"
# Global-shaped address bound ONLY inside the disposable namespace. Xray
# intentionally rejects RFC 5737 documentation destinations. No host route
# or external traffic to the actual address is permitted.
ECHO_ADDR = "93.184.216.34"
CASES = ((160,0,0),(1200,0,0),(160,40,5),(1200,40,5))
COUNT = 20

def exact(sock,n):
    data=b""
    while len(data)<n:
        part=sock.recv(n-len(data))
        require(bool(part),"Unexpected SOCKS EOF")
        data+=part
    return data

@contextlib.contextmanager
def associate(port):
    with socket.create_connection((ADDR,port),timeout=2) as control, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as data:
        control.settimeout(3)
        data.bind((ADDR,0))
        data.settimeout(.35)
        control.sendall(b"\x05\x01\x00")
        require(exact(control,2)==b"\x05\x00","SOCKS negotiation failed")
        control.sendall(b"\x05\x03\x00\x01"+b"\x00"*6)
        header=exact(control,4)
        require(header[:3]==b"\x05\x00\x00","SOCKS UDP associate failed")
        if header[3]==1:relay_addr=socket.inet_ntoa(exact(control,4))
        elif header[3]==3:relay_addr=exact(control,exact(control,1)[0]).decode("ascii")
        else:raise RuntimeError("Unsupported SOCKS UDP relay response")
        relay_port=struct.unpack("!H",exact(control,2))[0]
        require(relay_addr in (ADDR,"0.0.0.0") and relay_port!=0,"Unexpected relay address")
        yield data,(ADDR,relay_port)

def probe(sock,destination,payload,prefix=b"",timeout=.35):
    start=time.monotonic()
    sock.sendto(prefix+payload,destination)
    end=start+timeout
    while time.monotonic()<end:
        sock.settimeout(max(.001,end-time.monotonic()))
        try: answer,peer=sock.recvfrom(4096)
        except socket.timeout: return None
        if peer[0]==destination[0] and answer==prefix+payload:
            return (time.monotonic()-start)*1000
    return None

class Echo:
    def __init__(self):
        self.sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.sock.bind((ECHO_ADDR,0))
        self.sock.settimeout(.1)
        self.address=self.sock.getsockname()
        self.stop=threading.Event()
        self.thread=threading.Thread(target=self.loop,daemon=True)
        self.thread.start()
    def loop(self):
        while not self.stop.is_set():
            try: msg,peer=self.sock.recvfrom(4096)
            except socket.timeout:continue
            if len(msg)<8:continue
            seq,delay,drop_every=struct.unpack("!IHH",msg[:8])
            if delay>100 or drop_every>20:continue
            if drop_every and (seq+1)%drop_every==0:continue
            if delay:time.sleep(delay/1000)
            self.sock.sendto(msg,peer)
    def close(self):
        self.stop.set();self.thread.join(timeout=1);self.sock.close()
        require(not self.thread.is_alive(),"Echo endpoint failed to stop")

def payload(size,seq,delay,drop):
    return struct.pack("!IHH",seq,delay,drop)+os.urandom(size-8)

def metrics(samples):
    received=[x for x in samples if x is not None]
    require(bool(received),"No packet replies")
    ordered=sorted(received)
    p95=ordered[max(0,(95*len(ordered)+99)//100-1)]
    return {"received":len(received),"sent":len(samples),
            "median_ms":round(statistics.median(received),2),"p95_ms":round(p95,2)}

@contextlib.contextmanager
def singbox(binary,config,port,root):
    path=root/"singbox.json"
    path.write_text(json.dumps(config));path.chmod(0o600)
    q=subprocess.run([str(binary),"check","-c",str(path)],capture_output=True,timeout=10)
    require(q.returncode==0,"sing-box config check failed")
    child=subprocess.Popen([str(binary),"run","-c",str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            require(child.poll() is None,"sing-box stopped")
            try:
                with socket.create_connection((ADDR,port),timeout=.1):break
            except OSError:time.sleep(.1)
        else:raise RuntimeError("sing-box not ready")
        yield
    finally:
        child.terminate()
        try:child.wait(timeout=4)
        except subprocess.TimeoutExpired:child.kill();child.wait()

def check_isolation():
    require(os.geteuid()!=0,"Run the experiment as an ordinary account")
    require({n for _,n in socket.if_nameindex()}=={"lo"},"Only an isolated loopback interface is allowed")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe_socket:
        probe_socket.bind((ECHO_ADDR,0))
    for fam in ("-4","-6"):
        p=subprocess.run(["ip",fam,"route","show","default"],capture_output=True,text=True,timeout=5,check=True)
        require(not p.stdout.strip(),"Unexpected default route")

def main():
    check_isolation()
    require(len(sys.argv)==2,"Provide verified temporary sing-box binary")
    os.umask(0o077)
    echo=Echo()
    prefix=b"\x00\x00\x00\x01"+socket.inet_aton(ECHO_ADDR)+struct.pack("!H",echo.address[1])
    try:
        with tempfile.TemporaryDirectory(prefix="familyvpn-udp-") as directory:
            root=Path(directory)
            trust=ca(root,"lab");pair=leaf(root,"leaf",trust)
            require(valid(pair,trust[1]),"Lab certificate invalid")
            sp,cp=unused_port(),unused_port()
            while cp==sp:cp=unused_port()
            ident=str(uuid.uuid4())
            server=server_config(sp,ident,pair)
            # Loopback-only isolated namespace: the lab echo socket is the only
            # intended application destination. No public route exists. This is NOT a
            # production service configuration or private destination policy.
            server["outbounds"]=[{"tag":"isolated-echo","protocol":"freedom"}]
            server.pop("routing",None)
            client={
                "log":{"level":"warn","disabled":True},
                "inbounds":[{"type":"socks","tag":"local-test","listen":ADDR,"listen_port":cp}],
                "outbounds":[{"type":"vless","tag":"family-stage","server":ADDR,
                              "server_port":sp,"uuid":ident,
                              "tls":{"enabled":True,"server_name":HOST,
                                     "insecure":False,"min_version":"1.2",
                                     "certificate":trust[1].read_text()}}],
                "route":{"rules":[],"final":"family-stage"}}
            with singbox(Path(sys.argv[1]),client,cp,root):
                with xray(server,sp,root,"server"):
                    for size,delay,drop in CASES:
                        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as direct, associate(cp) as (tunnel,relay):
                            plain=[];proxied=[]
                            for i in range(COUNT):
                                plain.append(probe(direct,echo.address,payload(size,i,delay,drop)))
                                proxied.append(probe(tunnel,relay,payload(size,i,delay,drop),prefix))
                            a,b=metrics(plain),metrics(proxied)
                            expected=COUNT if not drop else COUNT-COUNT//drop
                            require(a["received"]==b["received"]==expected,"Unexpected echo delivery result")
                            print("UDP_CASE",size,"bytes","delay_ms",delay,"drop_every",drop,
                                  "direct",a,"tunnel",b,flush=True)
                    print("SYNTHETIC_UDP_ECHO_CASES: PASS",flush=True)
                # Same client, no server: fresh UDP association must not receive
                # an echo. The local echo remains reachable by direct control.
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as direct:
                    require(probe(direct,echo.address,payload(160,1,0,0)) is not None,"Echo baseline failed")
                with associate(cp) as (tunnel,relay):
                    require(probe(tunnel,relay,payload(160,1,0,0),prefix) is None,
                            "Unexpected echo while tunnel server stopped")
                print("STOPPED_SERVER_NO_ECHO: PASS",flush=True)
                with xray(server,sp,root,"restored-server"):
                    with associate(cp) as (tunnel,relay):
                        require(probe(tunnel,relay,payload(160,1,0,0),prefix,timeout=2) is not None,
                                "Same client could not reconnect")
                    print("SAME_RUNNING_CLIENT_NEW_ASSOCIATION_AFTER_RESTART: PASS",flush=True)
    finally:
        echo.close()
    print("UDP_TRANSPORT_LAB_PASS; isolated synthetic echo, not carrier/call acceptance",flush=True)

if __name__=="__main__":
    main()
