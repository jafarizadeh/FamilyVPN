#!/usr/bin/env python3
"""Real-kernel two-namespace TEST Shadowsocks gate acceptance.

Only run under root in an operator-created fresh network namespace.
A second namespace is created with no route to the host or Internet.
All configuration, addresses, credentials and data are synthetic.
"""
import base64
import contextlib
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from scripts import bynet_shadowsocks_gate as g

LISTEN="10.77.0.1"
PEER="10.77.0.2"
HOME="1.2.3.4"
TARGET="1.2.3.5"
PRIVATE="10.77.1.2"
PROXY=18882
HTTP=18880
UDP=18881
BODY=b"x"*(2*1024*1024)


def need(v,msg):
    if not v:raise RuntimeError(msg)


def cmd(args,*,timeout=5):
    p=subprocess.run([str(x) for x in args],capture_output=True,timeout=timeout)
    need(p.returncode==0,"Synthetic namespace command failed")
    return p.stdout


def ip(*a):
    return cmd(["ip",*a])


@contextlib.contextmanager
def process(args,**kw):
    p=subprocess.Popen([str(x) for x in args],stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**kw)
    try:yield p
    finally:g.terminate(p)


def wait_until(fn,seconds=4,label='unknown'):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if fn():return
        except (RuntimeError,ValueError,OSError):pass
        time.sleep(.05)
    raise RuntimeError("Synthetic readiness failed: "+label)


def main():
    need(os.geteuid()==0 and len(sys.argv)==4,"Use operator-created isolated namespace")
    need(os.readlink("/proc/self/ns/net")!=sys.argv[1],"Unexpected host namespace")
    need([x["ifname"] for x in json.loads(ip("-j","link","show"))]==["lo"],"Unexpected interface")
    need(not ip("-4","route","show","default").strip() and not ip("-6","route","show","default").strip(),"Unexpected route")
    user=pwd.getpwnam(sys.argv[2]);need(100<=user.pw_uid<65534,"Need dedicated synthetic unprivileged identity")
    xray=Path(sys.argv[3]).resolve()
    need(cmd([xray,"version"]).startswith(b"Xray 26.11.9"),"Wrong test engine")
    who=dict(user=user.pw_uid,group=user.pw_gid,extra_groups=[])
    with process(["unshare","--net","sleep","90"]) as peer:
        wait_until(lambda:os.readlink(f"/proc/{peer.pid}/ns/net")!=os.readlink("/proc/self/ns/net"),label="peer namespace")
        def ns(*a):return ["nsenter","-t",str(peer.pid),"-n",*a]
        def pcall(*a,timeout=5):return cmd(ns(*a),timeout=timeout)
        ip("link","set","lo","up")
        ip("link","add","eth0","type","veth","peer","name","peer0")
        ip("link","set","peer0","netns",str(peer.pid))
        ip("addr","add",LISTEN+"/24","dev","eth0");ip("link","set","eth0","up")
        pcall("ip","link","set","lo","up")
        pcall("ip","addr","add",PEER+"/24","dev","peer0");pcall("ip","link","set","peer0","up")
        for a in (HOME,TARGET,PRIVATE):
            pcall("ip","addr","add",a+"/32","dev","lo")
            ip("route","add",a+"/32","via",PEER,"dev","eth0")
        need(all(not x.strip() for x in (ip("-4","route","show","default"),ip("-6","route","show","default"),pcall("ip","-4","route","show","default"),pcall("ip","-6","route","show","default"))),"Unexpected Internet route")
        print("Isolated two-namespace path: PASS",flush=True)
        fixture=r'''
import http.server,threading,socket
class H(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  body=b"x"*(2*1024*1024)
  self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers()
  try:self.wfile.write(body)
  except OSError:pass
 def log_message(self,*a):pass
def serve_http(a):
 http.server.ThreadingHTTPServer((a,18880),H).serve_forever()
def udp():
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
  s.bind(("1.2.3.5",18881))
  while True:
   data,peer=s.recvfrom(1024);s.sendto(data,peer)
for a in ("1.2.3.4","1.2.3.5","10.77.1.2"):
 threading.Thread(target=serve_http,args=(a,),daemon=True).start()
threading.Thread(target=udp,daemon=True).start()
threading.Event().wait()
'''
        with process(ns(sys.executable,"-c",fixture)) as fixture_process,tempfile.TemporaryDirectory(prefix="bynet-ss-gate-lab-") as tmp:
            wait_until(lambda:b"1.2.3.5:18880 " in pcall("ss","-Hltn"),label="HTTP fixture")
            root=Path(tmp);os.chown(root,0,user.pw_gid);root.chmod(0o750)
            secret=base64.b64encode(secrets.token_bytes(16)).decode()
            server=g.server_config(LISTEN,secret,HOME)
            client={"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":PROXY,"protocol":"socks","settings":{"auth":"noauth","udp":True}}],
                    "outbounds":[{"tag":"TEST","protocol":"shadowsocks","settings":{"servers":[{"address":LISTEN,"port":g.PORT,"method":"2022-blake3-aes-128-gcm","password":secret}]}},{"tag":"block","protocol":"blackhole"}],
                    "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":[TARGET+"/32",HOME+"/32",PRIVATE+"/32"],"port":f"{HTTP},{UDP}","outboundTag":"TEST"},{"type":"field","network":"tcp,udp","outboundTag":"block"}]}}
            sf=root/"server.json";cf=root/"client.json"
            g.write_new(sf,server,0o640,user.pw_gid);g.write_new(cf,client,0o640,user.pw_gid)
            for f in (sf,cf):
                r=subprocess.run([str(xray),"run","-test","-config",str(f)],capture_output=True,timeout=8,**who)
                need(r.returncode==0,"Synthetic engine validation failed")
            source_uid=23456 if user.pw_uid!=23456 else 23457
            cfg=dict(uid=source_uid,interface="eth0",hostname="vpn.example.com",initial_home=HOME,source_bind=LISTEN,policy=dict(ucg_isolation_separately_verified_primary=True,lease_ms=180000,refresh_ms=60000))
            boot="00000000-0000-0000-0000-000000000001"
            state=g.boundary.initialize_state(cfg,boot,g.wan_executor.clock())
            req=g.boundary.request(cfg,state["history"],False,g.wan_executor.clock(),{})
            req["mode"]="initial"
            g.wan_executor.nft_apply(g.wan_guard._render(req,state["history"],20000))
            gate=g.Gate(LISTEN,HOME,user.pw_uid,"eth0")
            def lease():
                sampled=g.wan_executor.clock()
                raw=g.wan_executor.nft_read(["list","table","inet",g.wan_guard.TABLE])
                _,ms,deadline=g.source_lease(cfg,state,raw,boot,sampled,source_uid)
                return ms,deadline
            def fetch(dest,timeout=1.5):
                p=subprocess.run(ns("curl","--noproxy","","--socks5",f"127.0.0.1:{PROXY}","--connect-timeout","1","--max-time",str(timeout),"-fsS",f"http://{dest}:{HTTP}/test"),capture_output=True,timeout=timeout+2)
                return p.returncode==0 and p.stdout==BODY
            udp_code=r'''
import socket,struct
def exact(s,n):
 out=b""
 while len(out)<n:
  p=s.recv(n-len(out))
  if not p:raise RuntimeError("EOF")
  out+=p
 return out
with socket.create_connection(("127.0.0.1",18882),timeout=1) as ctl,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as d:
 ctl.settimeout(1);d.bind(("127.0.0.1",0));d.settimeout(1)
 ctl.sendall(b"\x05\x01\x00");assert exact(ctl,2)==b"\x05\x00"
 ctl.sendall(b"\x05\x03\x00\x01"+b"\x00"*6);h=exact(ctl,4);assert h[:3]==b"\x05\x00\x00" and h[3]==1
 ip=socket.inet_ntoa(exact(ctl,4));port=struct.unpack("!H",exact(ctl,2))[0]
 assert ip in ("0.0.0.0","127.0.0.1")
 p=b"\x00\x00\x00\x01"+socket.inet_aton("1.2.3.5")+struct.pack("!H",18881)+b"synthetic-test"
 d.sendto(p,("127.0.0.1",port));out,_=d.recvfrom(1024);assert out==p
'''
            try:
                gate.initialize()
                with process([xray,"run","-config",sf],**who) as worker, process(ns(xray,"run","-config",cf)) as client_proc:
                    wait_until(lambda:client_proc.poll() is None and b"127.0.0.1:18882 " in pcall("ss","-Hltn"),label="client SOCKS")
                    def listeners():
                        g.verify_sockets(LISTEN,user.pw_uid)
                        return worker.poll() is None
                    try:wait_until(listeners,label="worker sockets")
                    except RuntimeError:
                        print("Worker running:",worker.poll() is None)
                        # Synthetic namespace only: report socket family/port/owner match, no config.
                        for proto in ("tcp","udp","tcp6","udp6"):
                            with open("/proc/net/"+proto) as f:
                                next(f)
                                for line in f:
                                    v=line.split()
                                    port=int(v[1].split(":")[1],16)
                                    if port in (g.PORT,g.STATS_PORT):
                                        print("Socket",proto,port,"state",v[3],"correct UID",int(v[7])==user.pw_uid)
                        raise
                    wait_until(lambda:g.stats(xray,g.STATS_PORT,run_as=who)==(0,0),label="initial stats")
                    need(not fetch(TARGET),"Empty readiness admitted traffic")
                    print("Initial empty readiness: blocked",flush=True)
                    gate.refresh(*lease())
                    need(fetch(TARGET),"Authenticated 2 MiB TCP failed")
                    up,down=g.stats(xray,g.STATS_PORT,run_as=who)
                    need(up>0 and down>=len(BODY),"Counter proof failed")
                    print("Authenticated TCP and measured counters: PASS",flush=True)
                    gate.refresh(*lease())
                    r=subprocess.run(ns(sys.executable,"-c",udp_code),capture_output=True,timeout=4)
                    need(r.returncode==0,"UDP echo failed")
                    print("Authenticated UDP: PASS",flush=True)
                    gate.refresh(*lease());need(not fetch(HOME,1),"Home destination allowed")
                    gate.refresh(*lease());need(not fetch(PRIVATE,1),"Private destination allowed")
                    gate.refresh(*lease());need(fetch(TARGET),"Positive control failed")
                    print("Home and private destinations denied; positive control: PASS",flush=True)
                    # No refresh: kernel timeout closes the still-running worker's
                    # public ingress even if a controller stalls.
                    time.sleep(3.2)
                    need(worker.poll() is None and not fetch(TARGET,1),"Expired kernel lease admitted traffic")
                    print("Kernel readiness expiry with worker still alive: PASS",flush=True)
                    gate.refresh(*lease());need(fetch(TARGET),"Refresh positive control failed")
                    g.wan_executor.nft_apply(f"flush set inet {g.wan_guard.TABLE} ready\n")
                    try:lease()
                    except ValueError:pass
                    else:raise RuntimeError("Closed source guard accepted")
                    gate.close()
                    need(not fetch(TARGET,1),"Closed source admitted traffic")
                    print("Source guard closure: PASS",flush=True)
                gate.remove()
                need(not gate.owned,"Owned table cleanup failed")
                print("Independent table removed after owned worker exit: PASS",flush=True)
            finally:
                # The entire namespace is disposable. Never remove any host table.
                if gate.owned:
                    try:gate.remove()
                    except Exception:pass
    print("SHADOWSOCKS_TEST_GATE_LAB: PASS (synthetic only)",flush=True)
    return 0


if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception as e:
        print("TEST gate laboratory failed:",str(e) if isinstance(e,RuntimeError) else type(e).__name__,flush=True)
        raise SystemExit(1)
