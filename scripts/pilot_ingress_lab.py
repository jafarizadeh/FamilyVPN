#!/usr/bin/env python3
"""Disposable nftables source-restriction test in isolated Pi namespaces.

No external routes, root-namespace addresses or firewall changes. Synthetic
public addresses exist only in the isolated veth pair; no Internet contact.
Root only on the dedicated test Pi. Not a WAN or TLS acceptance test.
"""
import os
import pwd
import secrets
import subprocess
import time

from prepare_external_pilot import make_policy, PORT, USER

def run(*args, check=True, data=None, timeout=10):
    p=subprocess.run(args,input=data,text=True,capture_output=True,timeout=timeout)
    if check and p.returncode:
        raise RuntimeError("isolated lab command failed: "+args[0])
    return p

def must(value, message):
    if not value:
        raise RuntimeError(message)

def main():
    must(os.geteuid()==0,"Root required on dedicated Pi")
    account=pwd.getpwnam(USER)
    must(account.pw_uid>0 and account.pw_gid>0,"Invalid pilot account")
    suffix=secrets.token_hex(4)
    server="fvps-"+suffix; client="fvpc-"+suffix
    va="fpa"+suffix;vb="fpb"+suffix
    addr="192.168.50.1"
    allowed="9.9.9.9"
    denied="8.8.8.8"
    wan="8.8.4.4"
    created=[];pair=False;proc=None
    try:
        for n in (server,client):
            run("ip","netns","add",n);created.append(n)
            run("ip","-n",n,"link","set","lo","up")
        run("ip","link","add",va,"type","veth","peer","name",vb);pair=True
        run("ip","link","set",va,"netns",server)
        run("ip","link","set",vb,"netns",client)
        run("ip","-n",server,"link","set",va,"name","eth0")
        run("ip","-n",server,"link","set","eth0","up")
        run("ip","-n",client,"link","set",vb,"up")
        run("ip","-n",server,"addr","add",addr+"/32","dev","eth0")
        for a in (allowed,denied):
            run("ip","-n",client,"addr","add",a+"/32","dev",vb)
            run("ip","-n",server,"route","add",a+"/32","dev","eth0","src",addr)
        run("ip","-n",client,"route","add",addr+"/32","dev",vb)
        for n in created:
            for family in ("-4","-6"):
                must(not run("ip","-n",n,family,"route","show","default").stdout.strip(),"Unexpected default route")
        print("SYNTHETIC_NETWORKS_NO_DEFAULT_ROUTE: PASS",flush=True)
        program="import socket,sys\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((sys.argv[1],int(sys.argv[2])));s.listen(8)\nwhile True:\n c,_=s.accept();c.sendall(b'canary');c.close()\n"
        proc=subprocess.Popen(["ip","netns","exec",server,"/usr/bin/setpriv","--reuid",str(account.pw_uid),"--regid",str(account.pw_gid),"--clear-groups","/usr/bin/python3","-u","-c",program,addr,str(PORT)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(.3)
        must(proc.poll() is None,"Canary server not ready")
        probe="import socket,sys\ns=socket.socket();s.settimeout(1.5);s.bind((sys.argv[1],0));s.connect((sys.argv[2],int(sys.argv[3])));assert s.recv(6)==b'canary';s.close()"
        def accepted(source):
            return run("ip","netns","exec",client,"/usr/bin/python3","-c",probe,source,addr,str(PORT),check=False).returncode==0
        must(accepted(allowed) and accepted(denied),"Baseline probes failed")
        print("BOTH_SOURCE_POSITIVE_CONTROLS: PASS",flush=True)
        policy,_=make_policy(addr,wan,allowed,account.pw_uid)
        run("ip","netns","exec",server,"nft","-c","-f","-",data=policy)
        run("ip","netns","exec",server,"nft","-f","-",data=policy)
        must(accepted(allowed),"Allowed source failed")
        must(not accepted(denied),"Other source reached canary")
        must(accepted(allowed),"Post-denial positive control failed")
        print("ALLOWLISTED_SOURCE_ACCEPTED_OTHER_SOURCE_REJECTED: PASS",flush=True)
        run("ip","netns","exec",server,"nft","delete","table","inet","familyvpn_pilot")
        must(accepted(allowed) and accepted(denied),"Rollback positive controls failed")
        print("ISOLATED_RULE_ROLLBACK: PASS",flush=True)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=2)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for n in reversed(created):run("ip","netns","del",n,check=False)
        if pair:
            for dev in (va,vb):
                if run("ip","link","show","dev",dev,check=False).returncode==0:run("ip","link","del","dev",dev,check=False)
    must(not any(line.split()[0] in created for line in run("ip","netns","list").stdout.splitlines() if line.strip()),"Namespace cleanup failed")
    print("PILOT_SOURCE_FILTER_LAB: PASS (isolated synthetic traffic only)",flush=True)

if __name__=="__main__":main()
