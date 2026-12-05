#!/usr/bin/env python3
"""Operator WAN guard service boundary. All kernel operations are table-scoped."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import selectors
import stat
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bynet_wan_guard as guard
import bynet_wan_observer as observer
import bynet_wan_service as boundary

MAX = boundary.MAX_BYTES
NFT = "/usr/sbin/nft"
ROOT = "/var/lib/bynet-wan-guard"
OBS = "/var/lib/bynet-wan-observation"
OBS_CONFIG = "/etc/bynet-wan-observer.json"

def need(ok):
    if not ok:
        raise boundary.BoundaryError("service validation failed")

def clock():
    return observer.monotonic_ms()

def boot():
    return boundary.boot_id(Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip())

def read_file(dirfd, name, uid, mode, gid=None):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == uid and s.st_nlink == 1
             and stat.S_IMODE(s.st_mode) == mode and s.st_size <= MAX
             and (gid is None or s.st_gid == gid))
        return boundary.decode(f.read(MAX + 1))

@contextlib.contextmanager
def observation_dir(uid, gid):
    fd = os.open(OBS, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        need(s.st_uid == uid and s.st_gid == gid and stat.S_IMODE(s.st_mode) == 0o750)
        yield fd
    finally:
        os.close(fd)

def observe(uid, gid):
    need(os.geteuid() == uid and os.getegid() == gid)
    with os.fdopen(os.open(OBS_CONFIG, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == gid
             and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == 0o640 and s.st_size <= MAX)
        cfg = boundary.config(boundary.decode(f.read(MAX + 1)))
    start_boot = boot()
    proof = observer.collect(cfg["hostname"], cfg["source_bind"], transport=observer.HTTPSIPv4Transport())
    need(boot() == start_boot)
    raw = boundary.encode(boundary.receipt(cfg, start_boot, proof))
    with observation_dir(uid, gid) as fd:
        name = ".receipt-" + uuid.uuid4().hex
        try:
            n = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=fd)
            with os.fdopen(n, "wb") as f:
                os.fchmod(f.fileno(), 0o640)
                f.write(raw); f.flush(); os.fsync(f.fileno())
            os.replace(name, "receipt.json", src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            try: os.unlink(name, dir_fd=fd)
            except FileNotFoundError: pass
    return {"ok": True, "status": "observation_written"}

def nft_read(args):
    with subprocess.Popen([NFT, "-j", *args], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                          env={"PATH":"/usr/bin:/usr/sbin","LC_ALL":"C"}) as p:
        deadline = time.monotonic() + 1.0
        data = bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while True:
                    remain = deadline - time.monotonic()
                    need(remain > 0 and bool(sel.select(remain)))
                    part = os.read(p.stdout.fileno(), min(4096, MAX + 1 - len(data)))
                    if not part: break
                    data.extend(part); need(len(data) <= MAX)
            need(p.wait(timeout=max(.001, deadline-time.monotonic())) == 0)
            return bytes(data)
        finally:
            if p.poll() is None: p.kill(); p.wait()

def nft_apply(batch, *, deadline=None, lease_ms=0, fresh_until=None):
    need(type(batch) is str and 0 < len(batch) <= MAX and batch.endswith("\n"))
    # All caller batches originate from the strict planner or the one fixed closure.
    if deadline is not None:
        need(clock() + lease_ms + 1000 <= deadline and fresh_until is not None
             and clock() + 1000 < fresh_until)
    p = subprocess.run([NFT, "-f", "-"], input=batch.encode(), stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=1.0, check=False,
                       env={"PATH":"/usr/bin:/usr/sbin","LC_ALL":"C"})
    need(p.returncode == 0 and (deadline is None or (clock() < deadline and clock() < fresh_until)))

def exists():
    value = boundary.decode(nft_read(["list","tables"]))
    need(type(value) is dict and type(value.get("nftables")) is list)
    return any(x.get("table",{}).get("family") == "inet" and
               x.get("table",{}).get("name") == guard.TABLE for x in value["nftables"])

def verified(cfg, history=None, *, closed=False, expect_ready=False, deadline=None):
    raw = nft_read(["list","table","inet",guard.TABLE])
    value = boundary.decode(raw)
    sets = {x["set"]["name"]: x["set"].get("elem",[]) for x in value["nftables"] if "set" in x}
    actual = sets["denied"]
    need(type(actual) is list and cfg["initial_home"] in actual)
    if history is not None: need(set(actual) <= set(history))
    need(boundary.verify_snapshot(raw,cfg,actual,closed=closed,remaining_ms=guard.DEPLOYMENT_LEASE_MS))
    # nft 1.1.3 JSON reports integer SECONDS, not milliseconds. Independently
    # cap the reported lifetime; zero seconds is never a successful permit.
    entries = sets["ready"]
    if entries:
        e=entries[0]["elem"]
        need(type(e["timeout"]) is int and type(e["expires"]) is int
             and 0 <= e["expires"] <= e["timeout"] <= 180)
        if deadline is not None:
            need(e["expires"]*1000 <= max(0,deadline-clock())+1000)
    if expect_ready: need(bool(entries) and entries[0]["elem"]["expires"] > 0)
    return actual

def close(cfg):
    verified(cfg)
    nft_apply(boundary.CLOSE_BATCH)
    verified(cfg,closed=True)

def initialize(cfg, store, state):
    current_boot = boot()
    if exists():
        verified(cfg,state["history"])
        close(cfg)
        mode="update"
    else: mode="initial"
    updated=boundary.initialize_state(cfg,current_boot,clock(),state)
    store.write_state(updated)
    req=boundary.request(cfg,updated["history"],updated["exhausted"],clock(),{})
    req["mode"]=mode
    plan=guard.plan(req,deployment_policy=cfg["policy"])
    need(not plan["ready"])
    nft_apply(plan["batch"])
    need(set(verified(cfg,updated["history"],closed=True))==set(updated["history"]))
    return {"ok":True,"status":"initialized_closed"}

def refresh(cfg, store, state, uid, gid):
    verified(cfg,state["history"])
    with observation_dir(uid,gid) as fd:
        envelope=read_file(fd,"receipt.json",uid,0o640,gid)
    updated,draft=boundary.consume(state,envelope,cfg=cfg,boot=boot(),now=clock())
    store.write_state(updated)
    verified(cfg,updated["history"])
    plan=boundary.issuance_plan(cfg,updated,envelope["proof"],clock())
    need(set(plan["next_history"])==set(updated["history"]))
    deadline=plan["valid_until_ms"] if plan["ready"] else None
    fresh_until = (min(r["observed_ms"] for key in ("reflectors","resolvers")
                       for r in envelope["proof"][key]) + guard.MAX_AGE_MS) if plan["ready"] else None
    nft_apply(plan["batch"],deadline=deadline,lease_ms=plan["lease_ms"],fresh_until=fresh_until)
    need(set(verified(cfg,updated["history"],closed=not plan["ready"],expect_ready=plan["ready"],
                      deadline=deadline))==set(updated["history"]))
    return {"ok":True,"status":"ready" if plan["ready"] else "closed",
            "lease_ms":plan["lease_ms"],"history_count":len(updated["history"])}

def execute(mode, uid, gid):
    if mode=="observe": return observe(uid,gid)
    need(os.geteuid()==0)
    with boundary.PrivateStore(ROOT) as store:
        cfg=boundary.config(store.read("config.json"))
        try:
            if mode=="close":
                close(cfg)
                return {"ok":True,"status":"closed"}
            state=store.read("state.json")
            boundary.validate_state(state,cfg)
            if mode=="initialize": return initialize(cfg,store,state)
            return refresh(cfg,store,state,uid,gid)
        except Exception:
            # Never modify an unverified table. If it is valid, close the
            # ready set without touching retained denies. Otherwise existing
            # kernel lease expiry remains the independent fallback.
            try: close(cfg)
            except Exception: pass
            raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("observe","initialize","refresh","close"))
    parser.add_argument("--observer-uid",type=int,required=True)
    parser.add_argument("--observer-gid",type=int,required=True)
    args=parser.parse_args()
    try:
        need(0<args.observer_uid<2**31 and 0<args.observer_gid<2**31)
        print(json.dumps(execute(args.mode,args.observer_uid,args.observer_gid),sort_keys=True))
        return 0
    except Exception:
        print('{"ok":false,"status":"unavailable"}')
        return 1

if __name__=="__main__":
    raise SystemExit(main())
