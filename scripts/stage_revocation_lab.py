#!/usr/bin/env python3
"""Private-stage client revocation drill; only for the dedicated lab Pi.

Adds an ephemeral client, verifies the existing and temporary credentials,
removes the temporary client and verifies rejection. Always restores the exact
original configuration. No credentials are printed or written to Git.
This is a maintenance-window drill, not a production credential manager.
"""
import contextlib
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import time
import uuid

P = Path("/etc/familyvpn-stage")
X = "/usr/local/bin/xray"
SERVICE = "familyvpn-stage.service"
FIREWALL = "familyvpn-stage-firewall.service"

def run(args, check=True, timeout=20):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed (exit {p.returncode})")
    return p

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def ready(address, port):
    for _ in range(60):
        if run(["systemctl", "is-active", SERVICE], check=False).returncode == 0:
            try:
                with socket.create_connection((address, port), timeout=.2):
                    return
            except OSError:
                pass
        time.sleep(.15)
    raise RuntimeError("private stage did not become ready")

@contextlib.contextmanager
def test_client(root, profile, identifier):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg = {
        "log":{"loglevel":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks",
                     "settings":{"auth":"noauth","udp":False}}],
        "outbounds":[{"protocol":"vless","settings":{"vnext":[{
            "address":profile["address"],"port":profile["port"],
            "users":[{"id":identifier,"encryption":"none"}]}]},
            "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{
                "minVersion":"1.2","serverName":profile["serverName"],
                "certificates":[{"usage":"verify","certificateFile":str(P/"ca.crt")}]}}}]
    }
    path = root / (uuid.uuid4().hex + ".json")
    path.write_text(json.dumps(cfg));path.chmod(0o600)
    run([X,"run","-test","-config",str(path)])
    p = subprocess.Popen([X,"run","-config",str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if p.poll() is not None:
                raise RuntimeError("temporary client stopped")
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=.2): break
            except OSError:time.sleep(.1)
        else:raise RuntimeError("temporary client not ready")
        yield port
    finally:
        p.terminate()
        try:p.wait(timeout=3)
        except subprocess.TimeoutExpired:p.kill();p.wait()
        path.unlink(missing_ok=True)

def accepted(root, profile, identifier):
    with test_client(root,profile,identifier) as port:
        p=run(["curl","--noproxy","","--socks5-hostname",f"127.0.0.1:{port}",
               "-fsS","--connect-timeout","3","--max-time","7","-o","/dev/null",
               "-w","%{http_code}","https://example.com"],check=False,timeout=10)
        return p.returncode==0 and p.stdout=="200"

def atomic_config(path, data, metadata):
    # Same-filesystem replacement preserves the service group's access.
    fd,tmp=tempfile.mkstemp(prefix=".revocation-",suffix=".json",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.chown(tmp,metadata.st_uid,metadata.st_gid)
        os.chmod(tmp,stat.S_IMODE(metadata.st_mode))
        run(["runuser","-u","familyvpn-stage","--",X,"run","-test","-config",tmp])
        os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)

def main():
    if os.geteuid()!=0:
        raise SystemExit("Root required on dedicated test host")
    os.umask(0o077)
    marker=P/"deployment.marker"
    if P.is_symlink() or marker.is_symlink() or marker.read_text()!="familyvpn-stage-v1\n":
        raise SystemExit("Unexpected staging marker")
    run(["systemctl","is-active",SERVICE]);run(["systemctl","is-active",FIREWALL])
    run(["nft","list","table","inet","familyvpn_stage"])
    path=P/"config.json"
    if path.is_symlink():
        raise RuntimeError("Config is symlink")
    original=path.read_bytes();meta=path.stat()
    if meta.st_uid!=0 or stat.S_IMODE(meta.st_mode)!=0o640:
        raise RuntimeError("Unexpected configuration ownership")
    profile=json.loads((P/"owner-test.json").read_text())
    data=json.loads(original)
    clients=data["inbounds"][0]["settings"]["clients"]
    if len(data["inbounds"])!=1 or len(clients)!=1 or clients[0]["id"]!=profile["id"]:
        raise RuntimeError("Stage is not the expected one-client lab")
    second=str(uuid.uuid4())
    with tempfile.TemporaryDirectory(prefix="familyvpn-revoke-") as t:
        root=Path(t)
        require(accepted(root,profile,profile["id"]),"original client baseline")
        print("existing_client_baseline: PASS",flush=True)
        changed=False
        try:
            clients.append({"id":second})
            changed=True
            atomic_config(path,(json.dumps(data,indent=2)+"\n").encode(),meta)
            run(["systemctl","restart",SERVICE]);ready(profile["address"],profile["port"])
            with test_client(root,profile,profile["id"]) as first_port, test_client(root,profile,second) as second_port:
                def probe(port):
                    p=run(["curl","--noproxy","","--socks5-hostname",f"127.0.0.1:{port}",
                           "-fsS","--connect-timeout","3","--max-time","7","-o","/dev/null",
                           "-w","%{http_code}","https://example.com"],check=False,timeout=10)
                    return p.returncode==0 and p.stdout=="200"
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                    results=list(executor.map(probe,(first_port,second_port)))
                require(all(results),"parallel authorized client probes failed")
            print("two_authorized_clients_parallel_HTTPS: PASS",flush=True)
            atomic_config(path,original,meta)
            run(["systemctl","restart",SERVICE]);ready(profile["address"],profile["port"])
            require(not accepted(root,profile,second),"revoked client accepted")
            require(accepted(root,profile,profile["id"]),"existing client lost access after revoke")
            print("revoked_client_rejected_existing_client_preserved: PASS",flush=True)
        finally:
            if changed:
                try:
                    if path.read_bytes()!=original:
                        atomic_config(path,original,meta)
                        run(["systemctl","restart",SERVICE])
                    elif run(["systemctl","is-active",SERVICE],check=False).returncode != 0:
                        run(["systemctl","restart",SERVICE])
                    ready(profile["address"],profile["port"])
                    require(path.read_bytes()==original,"Original config not restored")
                    require(accepted(root,profile,profile["id"]),"Original client unavailable")
                except BaseException:
                    # Never remove the firewall on a failed recovery.
                    run(["systemctl","stop",SERVICE],check=False)
                    raise
    run(["nft","list","table","inet","familyvpn_stage"])
    run(["systemctl","is-active","ssh"])
    print("original_config_restored_and_SSH_healthy: PASS",flush=True)
    print("REVOCATION_DRILL: PASS (new connections; restart interrupts sessions; no mobile or WAN claim)",flush=True)
if __name__=="__main__":
    main()
