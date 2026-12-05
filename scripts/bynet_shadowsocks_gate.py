#!/usr/bin/env python3
"""Independent TEST-only Shadowsocks lifecycle and borrowed WAN readiness.

No changes to the existing ByNet controller, tables, database or credentials.
The trial uses a distinct nonlogin account, a distinct nft table, a one-use
root-owned arm receipt and a short kernel readiness lease. No router operations.
Activation is intentionally explicit, after dedicated forwarding review.
"""
import base64
import contextlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

# The installed service uses only root-owned immutable directories.
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
WAN=Path("/opt/bynet-wan-controller/20261204")
if WAN.is_dir():
    sys.path.insert(0,str(WAN))
from bynet_shadowsocks_trial import (Limit, MAX_BYTES, MAX_SECONDS, PORT,
    STATS_PORT, mobile_profile, server_config, trial_firewall_plan, terminate,
    stats, need, ipv4)
import bynet_wan_service as boundary
import bynet_wan_guard as wan_guard
import bynet_wan_executor as wan_executor

TABLE="bynet_test_ss"
USER="bynet-test-ss"
SERVICE="bynet-test-ss.service"
STATE=Path("/var/lib/bynet-test-ss")
RUN=Path("/run/bynet-test-ss")
XRAY=Path("/opt/bynet/releases/20261203-pi1/bin/xray")
MAX_LEASE_MS=3000
ARM_WINDOW=300


def source_lease(cfg,state,raw,boot,now_ms,source_uid):
    """Pure check of an independent, existing trusted WAN proof.

    This one-shot trial intentionally accepts only an unchanged singleton
    home-address history. A changed address or exhausted history stops it.
    """
    cfg=boundary.config(cfg)
    boundary.validate_state(state,cfg)
    need(type(source_uid) is int and cfg["uid"]==source_uid and cfg["interface"]=="eth0",
         "Source WAN guard scope changed")
    need(state["boot"]==boot and state["exhausted"] is False)
    need(state["history"]==[cfg["initial_home"]],"Home WAN address changed")
    age=now_ms-state["watermark_ms"]
    need(type(age) is int and 0<=age<=wan_guard.DEPLOYMENT_LEASE_MS,
         "Stale WAN state")
    need(boundary.verify_snapshot(raw,cfg,state["history"],
             remaining_ms=wan_guard.DEPLOYMENT_LEASE_MS),"WAN snapshot not verified")
    obj=boundary.decode(raw)
    ready=[x["set"].get("elem",[]) for x in obj["nftables"]
           if x.get("set",{}).get("name")=="ready"]
    need(len(ready)==1 and len(ready[0])==1)
    element=ready[0][0]["elem"]
    # Leave at least two seconds for integer rounding and bounded operations.
    deadline=min(now_ms+(element["expires"]-1)*1000,
                 state["watermark_ms"]+wan_guard.DEPLOYMENT_LEASE_MS)
    lease=min(MAX_LEASE_MS,deadline-now_ms-1500)
    need(lease>=1000,"Source readiness lease unavailable")
    return cfg,lease,deadline


def _read_source_once():
    need(os.geteuid()==0)
    with boundary.PrivateStore(wan_executor.ROOT) as s:
        cfg=s.read("config.json")
        state=s.read("state.json")
        sampled=wan_executor.clock()
        raw=wan_executor.nft_read(["list","table","inet",wan_guard.TABLE])
        cfg,lease,deadline=source_lease(cfg,state,raw,wan_executor.boot(),
                              sampled,pwd.getpwnam("bynet").pw_uid)
    # Scope is the same local Ethernet source as the existing observer.
    result=subprocess.run(["/usr/sbin/ip","-j","addr","show","dev",cfg["interface"]],
                          capture_output=True,timeout=1,check=True)
    data=json.loads(result.stdout)
    need(cfg["source_bind"] in {a["local"] for item in data for a in item["addr_info"]
                               if a["family"]=="inet"},"Data interface changed")
    return cfg,lease,deadline


def read_source():
    # The existing guard briefly locks its root-owned state during refresh.
    # Retry only that transient contention within a fixed bounded window;
    # invalid proof or changed scope fails immediately, and no retry can
    # extend the kernel lease already installed for this trial.
    end=time.monotonic()+.6
    while True:
        try:return _read_source_once()
        except BlockingIOError:
            if time.monotonic()>=end:raise
            time.sleep(.05)


def table_structure(raw):
    """Canonical owned-table structure; ignore only handles and ready membership."""
    data=boundary.decode(raw)
    need(type(data) is dict and set(data)=={"nftables"})
    objects=[]
    seen_table=False;seen_ready=False
    for obj in data["nftables"]:
        need(type(obj) is dict and len(obj)==1)
        kind,body=next(iter(obj.items()))
        need(type(body) is dict)
        if kind=="metainfo":
            continue
        need(kind in ("table","set","chain","rule"))
        body=dict(body);body.pop("handle",None)
        need(body.get("family")=="inet")
        if kind=="table":
            need(not seen_table and body["name"]==TABLE);seen_table=True
        else:
            need(body["table"]==TABLE)
        if kind=="set" and body["name"]=="ready":
            need(not seen_ready);seen_ready=True
            body.pop("elem",None)
        objects.append({kind:body})
    need(seen_table and seen_ready)
    return json.dumps(objects,sort_keys=True,separators=(",",":"))


class Gate:
    def __init__(self,listen,public,uid,iface):
        self.interface=iface
        self.plan=trial_firewall_plan(listen,public,uid,iface)
        self.expected=None
        self.owned=False

    @staticmethod
    def read():
        return wan_executor.nft_read(["list","table","inet",TABLE])

    @staticmethod
    def apply(batch):
        # The executor bounds each invocation and never logs addresses.
        wan_executor.nft_apply(batch)

    def verify(self):
        need(self.owned and self.expected==table_structure(self.read()),
             "Independent trial firewall changed")

    def verify_ready(self,opened):
        data=boundary.decode(self.read())
        sets=[item["set"].get("elem",[]) for item in data["nftables"]
              if item.get("set",{}).get("name")=="ready"]
        need(len(sets)==1 and type(sets[0]) is list)
        if not opened:
            need(sets[0]==[],"Trial readiness did not close")
            return
        need(len(sets[0])==1 and set(sets[0][0])=={"elem"})
        element=sets[0][0]["elem"]
        need(set(element)=={"val","timeout","expires"} and element["val"]==self.interface)
        need(type(element["timeout"]) is int and type(element["expires"]) is int
             and 0<=element["expires"]<=element["timeout"]<=MAX_LEASE_MS//1000)

    def initialize(self):
        need(not self.owned)
        # Exclusive create, never adopt/replace an existing table.
        result=subprocess.run(["/usr/sbin/nft","-c","-f","-"],input=self.plan.encode(),
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=2)
        need(result.returncode==0,"Trial firewall validation failed")
        self.apply(self.plan)
        self.owned=True
        self.expected=table_structure(self.read())
        self.verify_ready(False)

    def refresh(self,lease,deadline):
        need(type(lease) is int and 1000<=lease<=MAX_LEASE_MS)
        need(type(deadline) is int)
        self.verify()
        # A delayed operation cannot extend beyond the observed source lease.
        remaining=deadline-wan_executor.clock()-1000
        lease=min(lease,remaining)
        need(lease>=1000,"Source readiness expired during update")
        batch=(f'flush set inet {TABLE} ready\n'
               f'add element inet {TABLE} ready {{ "{self.interface}" timeout {lease}ms }}\n')
        wan_executor.nft_apply(batch,deadline=deadline,lease_ms=lease,fresh_until=deadline)
        self.verify()
        self.verify_ready(True)

    def close(self):
        if self.owned:
            self.verify()
            self.apply(f"flush set inet {TABLE} ready\n")
            self.verify_ready(False)

    def remove(self):
        if self.owned:
            self.close()
            self.verify()
            # Called only after owned worker process exit.
            self.apply(f"destroy table inet {TABLE}\n")
            self.owned=False


def protected_dir(path):
    need(path.is_absolute() and not any(p.is_symlink() for p in (path,*path.parents)))
    st=path.stat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700)


def read_private(path):
    need(not path.is_symlink())
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600
             and st.st_nlink==1 and st.st_size<8192)
        return boundary.decode(f.read(8192))


def write_new(path,value,mode=0o600,gid=0):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),mode)
        os.fchown(f.fileno(),0,gid)
        f.write(boundary.encode(value));f.flush();os.fsync(f.fileno())


def fsync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


CHECKPOINT_SECONDS=30


class Progress:
    """Durable, secret-free lower-bound observations; never a resume grant."""
    def __init__(self,path,limit,started_at,seconds,clock=time.time):
        need(type(started_at) is int and started_at>0)
        need(type(seconds) is int and 0<seconds<=MAX_SECONDS)
        self.path=path
        self.limit=limit
        self.clock=clock
        self.started_at=started_at
        self.expires_at=started_at+seconds
        self.last=(0,0)
        self.terminal=False
        self.next_checkpoint=0

    def expired(self):
        return self.clock()>=self.expires_at or self.limit.clock()>=self.limit.deadline

    def due(self):
        return self.limit.clock()>=self.next_checkpoint

    def lease_deadline(self):
        # The kernel lease cannot outlive either elapsed or wall-clock
        # validity, even when the proof/readiness transaction is delayed.
        remaining=min(self.expires_at-self.clock(),
                      self.limit.deadline-self.limit.clock())
        return wan_executor.clock()+max(0,int(remaining*1000))

    def save(self,status):
        need(status in ("starting","ready","paused","stopped") and not self.terminal)
        counts=self.limit.last
        need(all(n>=old for n,old in zip(counts,self.last)),"Counter checkpoint regressed")
        doc={"schema":1,"status":status,"started_at":self.started_at,
             "expires_at":self.expires_at,"quota_bytes":self.limit.quota,
             "observed_at":int(self.clock()),"upload_bytes":counts[0],
             "download_bytes":counts[1],"measured_bytes":sum(counts),
             "remaining_bytes_upper_bound":max(0,self.limit.quota-sum(counts)),
             "accounting_exact":False,"reason":self.limit.reason}
        if self.path.exists() or self.path.is_symlink():
            prev=read_private(self.path)
            need(prev.get("schema")==1 and prev.get("started_at")==self.started_at
                 and prev.get("expires_at")==self.expires_at
                 and prev.get("quota_bytes")==self.limit.quota
                 and prev.get("status")!="stopped"
                 and prev.get("upload_bytes")==self.last[0]
                 and prev.get("download_bytes")==self.last[1],
                 "Unexpected checkpoint state")
        else:
            need(self.next_checkpoint==0,"Checkpoint lost")
        tmp=self.path.parent/(".progress-"+secrets.token_hex(16)+".json")
        try:
            write_new(tmp,doc)
            os.replace(tmp,self.path)
            fsync_dir(self.path.parent)
        finally:
            tmp.unlink(missing_ok=True)
        self.last=counts
        self.terminal=(status=="stopped")
        self.next_checkpoint=self.limit.clock()+CHECKPOINT_SECONDS


def refresh_source(gate,expected,reader=None,cutoff=None):
    """Pause only on unavailable WAN proof, never on a changed owned table.

    The currently valid address and scope must match the initial trial.
    A transient loss of proof closes ingress and egress; a verified proof
    for the same scope can reopen it. Structural gate failures propagate.
    """
    if reader is None:reader=read_source
    try:
        fresh,lease,deadline=reader()
    except (OSError,ValueError,subprocess.SubprocessError):
        gate.close()
        return False
    if fresh!=expected:
        gate.close()
        return False
    if cutoff is not None:
        deadline=min(deadline,cutoff())
        # Leave time for the bounded verify/apply sequence. Near expiry,
        # prefer a short pause and let the normal time cutoff finish.
        if deadline-wan_executor.clock()<2500:
            gate.close()
            return False
    gate.refresh(lease,deadline)
    return True


def arm():
    protected_dir(STATE)
    need(not (STATE/"arm.json").exists() and not (STATE/"consumed.json").exists(),
         "Trial already armed or consumed")
    # Read-only source check; the operator attests dedicated router forwarding.
    read_source()
    now=int(time.time())
    write_new(STATE/"arm.json",{"purpose":"TEST-Shadowsocks-2022","created":now,
        "expires":now+ARM_WINDOW,"forwarding_reviewed":True,
        "quota_bytes":MAX_BYTES,"seconds":MAX_SECONDS})
    fsync_dir(STATE)


def consume_arm():
    protected_dir(STATE)
    marker=STATE/"arm.json";used=STATE/"consumed.json"
    need(not used.exists() and not used.is_symlink())
    a=read_private(marker)
    need(set(a)=={"purpose","created","expires","forwarding_reviewed","quota_bytes","seconds"})
    need(a["purpose"]=="TEST-Shadowsocks-2022" and a["forwarding_reviewed"] is True)
    need(type(a["created"]) is int and type(a["expires"]) is int
         and a["expires"]-a["created"]==ARM_WINDOW
         and a["created"]<=time.time()<a["expires"])
    need(type(a["quota_bytes"]) is int and 0<a["quota_bytes"]<=MAX_BYTES)
    need(type(a["seconds"]) is int and 0<a["seconds"]<=MAX_SECONDS)
    # Persistent one-shot claim precedes credentials or listener creation.
    os.rename(marker,used);fsync_dir(STATE)
    return a


def port_free(listen):
    for addr,p,kind in ((listen,PORT,socket.SOCK_STREAM),(listen,PORT,socket.SOCK_DGRAM),
                        ("127.0.0.1",STATS_PORT,socket.SOCK_STREAM)):
        with socket.socket(socket.AF_INET,kind) as s:
            s.bind((addr,p))


def verify_sockets(listen,uid):
    """Verify bound data TCP/UDP and local stats are owned by the trial UID."""
    wanted={(listen,PORT,"tcp"),(listen,PORT,"udp"),("127.0.0.1",STATS_PORT,"tcp")}
    found=set()
    for proto in ("tcp","udp"):
        with open("/proc/net/"+proto,encoding="ascii") as f:
            next(f)
            for line in f:
                v=line.split()
                ip_hex,port_hex=v[1].split(":")
                endpoint=(socket.inet_ntoa(struct.pack("<I",int(ip_hex,16))),int(port_hex,16),proto)
                if endpoint not in wanted:continue
                if proto=="tcp" and v[3]!="0A":continue
                need(int(v[7])==uid and int(v[9])!=0,"Foreign trial listener")
                found.add(endpoint)
    need(found==wanted,"Trial listeners not ready")


def verified_engine():
    need(XRAY.is_absolute() and not any(p.is_symlink() for p in (XRAY,*XRAY.parents)))
    st=XRAY.stat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_mode&0o6022==0)
    r=subprocess.run([str(XRAY),"version"],capture_output=True,timeout=4)
    need(r.returncode==0 and r.stdout.startswith(b"Xray 26.11.9"))


def run_trial():
    need(os.geteuid()==0)
    verified_engine()
    cfg,lease,deadline=read_source()
    account=pwd.getpwnam(USER)
    uid,gid=account.pw_uid,account.pw_gid
    need(uid!=0 and uid!=cfg["uid"] and account.pw_shell in ("/usr/sbin/nologin","/sbin/nologin"))
    listen=cfg["source_bind"];public=cfg["initial_home"];iface=cfg["interface"]
    port_free(listen)
    protected_dir(RUN)
    receipt=consume_arm()
    os.chown(RUN,0,gid);RUN.chmod(0o750)
    limit=Limit(receipt["quota_bytes"],receipt["seconds"])
    progress=Progress(STATE/"status.json",limit,int(time.time()),receipt["seconds"])
    gate=Gate(listen,public,uid,iface)
    secret=base64.b64encode(secrets.token_bytes(16)).decode()
    profile_paths=[]
    child=None
    stop=[False]
    def stopping(*_):stop[0]=True
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,stopping)
    who={"user":uid,"group":gid,"extra_groups":[]}
    def read_counts():
        return stats(XRAY,STATS_PORT,run_as=who)
    phase="checkpoint_start"
    try:
        progress.save("starting")
        phase="firewall_initialize"
        # Keep ingress closed through startup. Do not write operational
        # credentials into the source tree, service arguments or logs.
        gate.initialize()
        phase="runtime_config"
        conf=RUN/"server.json"
        write_new(conf,server_config(listen,secret,public),0o640,gid)
        phase="engine_config_check"
        check=subprocess.run([str(XRAY),"run","-test","-config",str(conf)],
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=6,**who)
        need(check.returncode==0,"Trial worker configuration rejected")
        phase="engine_start"
        child=subprocess.Popen([str(XRAY),"run","-config",str(conf)],stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**who)
        phase="listener_and_stats"
        end=time.monotonic()+3
        while True:
            need(child.poll() is None and not stop[0] and time.monotonic()<end,"Trial worker unavailable")
            try:
                verify_sockets(listen,uid);counts=read_counts()
                break
            except Exception:
                time.sleep(.1)
        phase="initial_counts"
        need(limit.observe(counts))
        phase="source_recheck"
        phase="initial_readiness"
        need(refresh_source(gate,cfg,cutoff=progress.lease_deadline),
             "Initial trial readiness unavailable")
        phase="profile_issue"
        for platform in ("android","ios"):
            path=STATE/("TEST-Shadowsocks-"+platform+".json")
            write_new(path,mobile_profile(public,secret,platform));profile_paths.append(path)
        fsync_dir(STATE)
        phase="checkpoint_ready"
        progress.save("ready")
        print(json.dumps({"test":"Shadowsocks 2022","status":"ready",
                          "duration_seconds":receipt["seconds"],
                          "quota_bytes":receipt["quota_bytes"],
                          "expires_at":progress.expires_at}),flush=True)
        available=True
        while not stop[0] and child.poll() is None:
            if progress.expired():
                limit.reason="time_limit";break
            phase="running_counts"
            if not limit.observe(read_counts()):break
            if progress.expired():
                limit.reason="time_limit";break
            phase="running_readiness"
            current=refresh_source(gate,cfg,cutoff=progress.lease_deadline)
            status="ready" if current else "paused"
            phase="checkpoint_running"
            if current!=available:
                progress.save(status)
                print(json.dumps({"test":"Shadowsocks 2022","status":status}),flush=True)
            elif progress.due():
                progress.save(status)
            available=current
            time.sleep(.35 if available else .75)
        if limit.reason is None:
            limit.reason="operator_stop" if stop[0] else "worker_stopped"
    except Exception as exc:
        import traceback
        frame=traceback.extract_tb(exc.__traceback__)[-1]
        print(json.dumps({"test":"Shadowsocks 2022","status":"failed","phase":phase,
            "exception_type":type(exc).__name__,"function":frame.name,"line":frame.lineno}),flush=True)
        if limit.reason is None:limit.reason="unavailable"
        raise
    finally:
        # Close the lease first. Kernel expiration is an independent fallback
        # on controller death. Do not delete a modified or foreign table.
        cleanup=True
        try:gate.close()
        except Exception:cleanup=False
        # Observe a final lower bound after closing the data gate. There is
        # no readmission on lost telemetry, unexpected termination or reboot.
        if child is not None and child.poll() is None:
            try:limit.capture(read_counts())
            except Exception:pass
        if child is not None:terminate(child)
        if child is None or child.poll() is not None:
            try:gate.remove()
            except Exception:cleanup=False
        else:cleanup=False
        for path in profile_paths:path.unlink(missing_ok=True)
        (RUN/"server.json").unlink(missing_ok=True)
        limit.reason=limit.reason or "unavailable"
        try:
            progress.save("stopped")
        except Exception:
            cleanup=False
        write_new(STATE/"result.json",{"reason":limit.reason,
                   "measured_bytes":sum(limit.last),"accounting_exact":False,
                   "quota_bytes":limit.quota,"expires_at":progress.expires_at,
                   "firewall_cleanup_confirmed":cleanup})
        fsync_dir(STATE)
        print(json.dumps({"test":"Shadowsocks 2022","status":"stopped",
                 "reason":limit.reason or "unavailable","measured_bytes":sum(limit.last),
                 "firewall_cleanup_confirmed":cleanup}),flush=True)
        need(cleanup,"Trial cleanup requires inspection")


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("check","arm","run"))
    parser.add_argument("--confirm-dedicated-forwarding",action="store_true")
    args=parser.parse_args()
    try:
        need(os.geteuid()==0)
        if args.command=="check":
            need(not args.confirm_dedicated_forwarding)
            protected_dir(STATE)
            verified_engine()
            cfg,lease,deadline=read_source()
            account=pwd.getpwnam(USER)
            need(account.pw_uid!=0 and account.pw_uid!=cfg["uid"] and
                 account.pw_shell in ("/usr/sbin/nologin","/sbin/nologin"))
            tables=boundary.decode(wan_executor.nft_read(["list","tables"]))
            need(not any(x.get("table",{}).get("family")=="inet" and
                         x.get("table",{}).get("name")==TABLE for x in tables["nftables"]))
            need(not (STATE/"arm.json").exists() and not (STATE/"consumed.json").exists())
            print('{"test":"Shadowsocks 2022","status":"inactive_preflight_pass"}',flush=True)
        elif args.command=="arm":
            need(args.confirm_dedicated_forwarding,"Explicit forwarding review required")
            arm()
            print('{"test":"Shadowsocks 2022","status":"armed_once"}',flush=True)
        else:
            need(not args.confirm_dedicated_forwarding)
            run_trial()
        return 0
    except Exception:
        print('{"test":"Shadowsocks 2022","status":"unavailable"}',flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
