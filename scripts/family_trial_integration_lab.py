#!/usr/bin/env python3
"""Integrated restricted trial in two disposable namespaces; no WAN or phones.

Root only on the dedicated lab Pi. All global-shaped addresses are synthetic
aliases in isolated veth namespaces without Internet/default routes. Existing
host services, firewall, addresses, router configuration and profiles are not
modified or read. The lab checks actual Xray, sing-box and nftables behavior.
"""
import contextlib
import copy
import json
import os
from pathlib import Path
import pwd
import secrets
import subprocess
import sys
import tempfile
import time
import uuid

from certificate_rotation_lab import ca,leaf,valid,require
from family_trial_bundle import render
from prepare_external_pilot import CERT_NAME,PORT,USER
from private_stage import XRAY
from singbox_interop_lab import prepare_binary

BIND="192.168.50.1"
ALLOWED="9.9.9.9"
DENIED="8.8.8.8"
WAN="8.8.4.4"
PUBLIC="93.184.216.34"
PRIVATE="192.168.50.2"
DEST_PORT=18555
SOCKS_PORT=18556
BODY="familyvpn-canary"


def cmd(*args,check=True,data=None,timeout=12):
    p=subprocess.run(args,input=data,text=True,capture_output=True,timeout=timeout)
    if check and p.returncode:
        raise RuntimeError("Lab command failed: "+Path(args[0]).name)
    return p


def ns(n,*args):
    return ["ip","netns","exec",n,*args]


def identity(account):
    return ["setpriv","--reuid",str(account.pw_uid),"--regid",str(account.pw_gid),"--clear-groups"]


@contextlib.contextmanager
def process(args):
    q=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(.15)
        require(q.poll() is None,"Lab process exited")
        yield q
    finally:
        if q.poll() is None:
            q.terminate()
            try:q.wait(timeout=3)
            except subprocess.TimeoutExpired:q.kill();q.wait()


def save(p,obj,gid):
    p.write_text(json.dumps(obj))
    os.chown(p,0,gid);p.chmod(0o640)


CANARY=r"""
import http.server,sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers();self.wfile.write(b"familyvpn-canary")
    def log_message(self,*a):pass
with http.server.ThreadingHTTPServer((sys.argv[1],int(sys.argv[2])),Handler) as s:s.serve_forever()
"""


def fetch(n,addr,proxy=False,source=None):
    a=["curl","--noproxy","","-fsS","--connect-timeout","2","--max-time","4"]
    if proxy:a+=["--socks5-hostname","127.0.0.1:"+str(SOCKS_PORT)]
    if source:a+=["--interface",source]
    p=cmd(*ns(n,*a,"http://"+addr+":"+str(DEST_PORT)),check=False,timeout=6)
    return p.returncode==0 and p.stdout==BODY


@contextlib.contextmanager
def client(n,binary,account,root,profile,source,dev,*,bad_id=False,bad_ca=None):
    cmd("ip","-n",n,"route","replace",BIND+"/32","dev",dev,"src",source)
    route=json.loads(cmd("ip","-n",n,"-j","route","get",BIND).stdout)
    require(len(route)==1 and route[0].get("prefsrc")==source,"Wrong synthetic client route")
    c=copy.deepcopy(profile)
    # Test the server-side policy itself. The synthetic direct route models
    # the post-DNAT endpoint; replace phone TUN with a local SOCKS test listener.
    c["inbounds"]=[{"type":"socks","tag":"lab","listen":"127.0.0.1","listen_port":SOCKS_PORT}]
    c["outbounds"][0]["server"]=BIND
    c["route"]={"rules":[],"final":"family-stage"}
    if bad_id:c["outbounds"][0]["uuid"]=str(uuid.uuid4())
    if bad_ca is not None:c["outbounds"][0]["tls"]["certificate"]=bad_ca
    path=root/"socks-lab.json"
    save(path,c,account.pw_gid)
    cmd(*ns(n,*identity(account),str(binary),"check","-c",str(path)))
    with process(ns(n,*identity(account),str(binary),"run","-c",str(path))):
        for _ in range(40):
            state=cmd(*ns(n,"ss","-H","-lnt","sport","=",":"+str(SOCKS_PORT))).stdout
            if state.strip():break
            time.sleep(.05)
        else:raise RuntimeError("SOCKS listener not ready")
        yield


def main():
    require(os.geteuid()==0,"Root required for isolated network namespaces")
    os.umask(0o077)
    pilot=pwd.getpwnam(USER); operator=pwd.getpwnam("rpi")
    require(pilot.pw_uid>0 and operator.pw_uid>0 and pilot.pw_uid!=operator.pw_uid,
            "Distinct nonroot lab identities required")
    suffix=secrets.token_hex(4)
    server="fvts-"+suffix; remote="fvtc-"+suffix
    va="fta"+suffix; vb="ftb"+suffix
    created=[];pair=False
    try:
        with tempfile.TemporaryDirectory(prefix="familyvpn-trial-integration-") as directory:
            root=Path(directory);root.chmod(0o711)
            sroot=root/"server";sroot.mkdir(mode=0o750);os.chown(sroot,0,pilot.pw_gid);sroot.chmod(0o750)
            croot=root/"client";croot.mkdir(mode=0o750);os.chown(croot,0,operator.pw_gid);croot.chmod(0o750)
            binary=prepare_binary(croot,operator.pw_gid)
            trust=ca(sroot,"lab-ca");other=ca(sroot,"lab-wrong")
            certpair=leaf(sroot,"lab-leaf",trust,CERT_NAME)
            require(valid(certpair,trust[1],CERT_NAME),"Invalid trial leaf/key")
            for p in certpair:
                os.chown(p,0,pilot.pw_gid);p.chmod(0o640)
            ident=str(uuid.uuid4()); excluded=[str(uuid.uuid4())]
            bundles={mode:render(BIND,"192.168.50.0/24",WAN,ALLOWED,pilot.pw_uid,
                                 ident,trust[1].read_text(),platform=mode,previous_ids=excluded)
                     for mode in ("android","ios")}
            # Verify unmodified rendered phone candidate schema first.
            for mode,b in bundles.items():
                p=croot/(mode+".json");save(p,b["profile"],operator.pw_gid)
                cmd(*identity(operator),str(binary),"check","-c",str(p))
                print(mode+"_FRESH_TRIAL_PROFILE_CORE_CHECK: PASS",flush=True)
            selected=bundles["ios"]
            cfg=copy.deepcopy(selected["config"])
            certs=cfg["inbounds"][0]["streamSettings"]["tlsSettings"]["certificates"][0]
            certs.update(certificateFile=str(certpair[1]),keyFile=str(certpair[0]))
            conf=sroot/"server.json";save(conf,cfg,pilot.pw_gid)
            cmd(*identity(pilot),XRAY,"run","-test","-config",str(conf))
            # Refuse collisions before creating any namespace or interface.
            existing={l.split()[0] for l in cmd("ip","netns","list").stdout.splitlines() if l.strip()}
            require(not ({server,remote}&existing),"Lab namespace collision")
            require(all(cmd("ip","link","show","dev",n,check=False).returncode!=0 for n in (va,vb)),
                    "Lab veth collision")
            for name in (server,remote):
                cmd("ip","netns","add",name);created.append(name)
                cmd("ip","-n",name,"link","set","lo","up")
            cmd("ip","link","add",va,"type","veth","peer","name",vb);pair=True
            cmd("ip","link","set",va,"netns",server)
            cmd("ip","link","set",vb,"netns",remote)
            cmd("ip","-n",server,"link","set",va,"name","eth0")
            cmd("ip","-n",server,"link","set","eth0","up")
            cmd("ip","-n",remote,"link","set",vb,"up")
            cmd("ip","-n",server,"addr","add",BIND+"/32","dev","eth0")
            for addr in (ALLOWED,DENIED,WAN,PUBLIC,PRIVATE):
                cmd("ip","-n",remote,"addr","add",addr+"/32","dev",vb)
                cmd("ip","-n",server,"route","add",addr+"/32","dev","eth0","src",BIND)
            cmd("ip","-n",remote,"route","add",BIND+"/32","dev",vb,"src",ALLOWED)
            for name in created:
                for family in ("-4","-6"):
                    require(not cmd("ip","-n",name,family,"route","show","default").stdout.strip(),
                            "Unexpected default route")
            print("NO_EXTERNAL_ROUTE_IN_LAB: PASS",flush=True)
            with contextlib.ExitStack() as stack:
                for addr in (PUBLIC,PRIVATE,WAN):
                    stack.enter_context(process(ns(remote,sys.executable,"-u","-c",CANARY,addr,str(DEST_PORT))))
                require(all(fetch(server,addr) for addr in (PUBLIC,PRIVATE,WAN)),"Direct canary baseline failed")
                print("ALL_CANARY_POSITIVE_CONTROLS: PASS",flush=True)
                cmd(*ns(server,"nft","-c","-f","-"),data=selected["isolation"])
                cmd(*ns(server,"nft","-f","-"),data=selected["isolation"])
                with process(ns(server,*identity(pilot),XRAY,"run","-config",str(conf))):
                    require(bool(cmd(*ns(server,"ss","-H","-lnt","sport","=",":"+str(PORT))).stdout.strip()),
                            "Xray listener unavailable")
                    for mode in ("ios","android"):
                        with client(remote,binary,operator,croot,bundles[mode]["profile"],ALLOWED,vb):
                            require(fetch(remote,PUBLIC,True),"Authorized client failed")
                            require(not fetch(remote,PRIVATE,True) and not fetch(remote,WAN,True),
                                    "Home private or current WAN reached")
                            require(fetch(remote,PUBLIC,True),"Positive control after blocked egress failed")
                        print(mode+"_VALID_CREDENTIAL_AND_HOME_EGRESS_BLOCKS: PASS",flush=True)
                    for name,kwargs,source in (
                        ("WRONG_DEVICE_ID",{"bad_id":True},ALLOWED),
                        ("WRONG_CA",{"bad_ca":other[1].read_text()},ALLOWED),
                        ("WRONG_SOURCE",{},DENIED)):
                        with client(remote,binary,operator,croot,selected["profile"],source,vb,**kwargs):
                            require(not fetch(remote,PUBLIC,True),"Negative trial condition accepted")
                        with client(remote,binary,operator,croot,selected["profile"],ALLOWED,vb):
                            require(fetch(remote,PUBLIC,True),"Post-negative positive control failed")
                        print(name+"_REJECTED_WITH_POSITIVE_CONTROL: PASS",flush=True)
                require(not cmd(*ns(server,"ss","-H","-lnt","sport","=",":"+str(PORT))).stdout.strip(),
                        "Temporary server listener remains")
                require(all(fetch(server,addr) for addr in (PUBLIC,PRIVATE,WAN)),"Unrelated canary lost")
                print("TRIAL_STOP_AND_UNRELATED_DIRECT_CONTROLS: PASS",flush=True)
    finally:
        for name in reversed(created):cmd("ip","netns","del",name,check=False)
        if pair:
            for n in (va,vb):
                if cmd("ip","link","show","dev",n,check=False).returncode==0:
                    cmd("ip","link","del","dev",n,check=False)
    require(not any(l.split()[0] in created for l in cmd("ip","netns","list").stdout.splitlines() if l.strip()),
            "Namespace cleanup failed")
    print("INTEGRATED_FAMILY_TRIAL_LAB: PASS; isolated synthetic test only",flush=True)


if __name__=="__main__":main()
