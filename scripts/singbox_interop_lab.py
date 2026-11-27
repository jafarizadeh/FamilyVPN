#!/usr/bin/env python3
"""Private sing-box interoperability lab. Root on dedicated test Pi only.

Uses a temporary verified upstream binary, local staging profile, and a loopback
SOCKS listener running as the authorized non-root lab account. No mobile
credentials, public endpoints, permanent binaries, trust-store changes or WAN
forwarding are created. This is not an actual mobile/OS TUN test.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import uuid

from mobile_client_profile import render
from verify_private_stage import udp_dns

VERSION = "1.14.5"
ASSET = f"sing-box-{VERSION}-linux-arm64.tar.gz"
SHA256 = "1bd0560b1afd4695fb29a28f86131f8426f6cd3ac5f6e844cafae0ab6f493023"
URL = f"https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/{ASSET}"
STAGE = Path("/etc/familyvpn-stage")

def require(cond, message):
    if not cond:
        raise RuntimeError(message)

def command(*args, timeout=30, check=True):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {p.returncode}")
    return p

def prepare_binary(root, gid):
    archive = root / ASSET
    req = urllib.request.Request(URL, headers={"User-Agent": "FamilyVPN private interoperability lab"})
    h = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(req, timeout=30) as source, archive.open("xb") as out:
        while True:
            chunk = source.read(1024*1024)
            if not chunk:
                break
            size += len(chunk)
            require(size <= 40_000_000, "Unexpected upstream archive size")
            out.write(chunk)
            h.update(chunk)
    require(h.hexdigest() == SHA256, "Upstream binary digest mismatch")
    binary = root / "sing-box"
    with tarfile.open(archive, "r:gz") as tar:
        members = [m for m in tar.getmembers() if m.name == f"sing-box-{VERSION}-linux-arm64/sing-box"]
        require(len(members)==1 and members[0].isfile() and members[0].size < 150_000_000,
                "Unexpected binary archive layout")
        with tar.extractfile(members[0]) as f, binary.open("xb") as out:
            while True:
                b=f.read(1024*1024)
                if not b:break
                out.write(b)
    os.chown(binary,0,gid);binary.chmod(0o750)
    archive.unlink()
    print("upstream_sing_box_archive_digest: PASS",flush=True)
    return binary

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def store(path,data,gid):
    path.write_text(json.dumps(data))
    os.chown(path,0,gid);path.chmod(0o640)

@contextlib.contextmanager
def client(root,binary,gid,user,profile,ca,label,modify=None):
    p=port()
    cfg=render(profile,ca,mode="socks",socks_port=p)
    if modify:
        modify(cfg)
    path=root/(label+".json")
    store(path,cfg,gid)
    command("runuser","-u",user,"--",str(binary),"check","-c",str(path))
    child=subprocess.Popen(["runuser","-u",user,"--",str(binary),"run","-c",str(path)],
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            require(child.poll() is None,"temporary sing-box stopped")
            try:
                with socket.create_connection(("127.0.0.1",p),timeout=.15):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("temporary client not ready")
        yield p
    finally:
        child.terminate()
        try:child.wait(timeout=5)
        except subprocess.TimeoutExpired:child.kill();child.wait()
        path.unlink(missing_ok=True)

def fetch(proxy,url):
    return command("curl","--noproxy","","--socks5-hostname",f"127.0.0.1:{proxy}",
                   "-fsS","--connect-timeout","3","--max-time","7","-o","/dev/null",
                   "-w","%{http_code}",url,timeout=10,check=False)

def main():
    require(os.geteuid()==0,"root required to read protected private stage profile")
    os.umask(0o077)
    for unit in ("familyvpn-stage.service","familyvpn-stage-firewall.service","familyvpn-stage-guard.timer"):
        command("systemctl","is-active",unit)
    profile=json.loads((STAGE/"owner-test.json").read_text())
    ca=(STAGE/"ca.crt").read_text()
    command("openssl","verify","-CAfile",str(STAGE/"ca.crt"),"-verify_hostname",profile["serverName"],str(STAGE/"server.crt"))
    command("openssl","x509","-in",str(STAGE/"server.crt"),"-checkend","86400","-noout")
    user="rpi";gid=pwd.getpwnam(user).pw_gid
    with tempfile.TemporaryDirectory(prefix="familyvpn-singbox-lab-") as d:
        root=Path(d)
        os.chown(root,0,gid);root.chmod(0o750)
        binary=prepare_binary(root,gid)
        version=command("runuser","-u",user,"--",str(binary),"version").stdout.splitlines()
        require(any(VERSION in line for line in version),"unexpected sing-box version")
        print("sing_box_version:",VERSION,flush=True)
        for mode in ("android","ios"):
            f=root/(mode+".json")
            store(f,render(profile,ca,mode=mode),gid)
            command("runuser","-u",user,"--",str(binary),"check","-c",str(f))
            print(mode+"_candidate_core_config_check: PASS",flush=True)
            f.unlink()
        command("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                "-subj","/CN=FamilyVPN unrelated test CA","-addext","basicConstraints=critical,CA:TRUE",
                "-keyout",str(root/"wrong.key"),"-out",str(root/"wrong.crt"))
        unrelated=(root/"wrong.crt").read_text()
        (root/"wrong.key").unlink()
        with client(root,binary,gid,user,profile,ca,"positive") as proxy:
            p=fetch(proxy,"https://example.com")
            require(p.returncode==0 and p.stdout=="200","sing-box TLS TCP failed")
            print("sing_box_to_xray_authenticated_TCP: PASS",flush=True)
            udp_dns(proxy)
            print("sing_box_to_xray_UDP_DNS: PASS",flush=True)
            for name,trust,mutate in (
                    ("untrusted_ca",unrelated,None),
                    ("wrong_hostname",ca,lambda c:c["outbounds"][0]["tls"].update(server_name="wrong.invalid")),
                    ("unknown_client",ca,lambda c:c["outbounds"][0].update(uuid=str(uuid.uuid4())))):
                with client(root,binary,gid,user,profile,trust,name,modify=mutate) as bad:
                    require(fetch(bad,"https://example.com").returncode!=0,name+" unexpectedly accepted")
                    require(fetch(proxy,"https://example.com").returncode==0,"positive control failed")
                    print(name+"_rejected_with_positive_control: PASS",flush=True)
    print("SING_BOX_INTEROP_LAB: PASS (private host only; mobile TUN and WAN not tested)",flush=True)

if __name__=="__main__":
    main()
