#!/usr/bin/env python3
"""Verify the prepared restricted pilot's effective policy before/while running.

Read-only checks, except explicitly authorized one-time admission or a stop-only
guard. No router operations. A guard is periodic, not a continuous guarantee.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import pwd
import grp
import socket
import stat
import subprocess
import time

if __package__:
    from . import prepare_external_pilot as pilot
    from . import check_private_stage as audit
    from . import private_stage as stage
    from . import family_trial_bundle as bundle
    from . import family_trial_session as session
else:
    import prepare_external_pilot as pilot
    import check_private_stage as audit
    import private_stage as stage
    import family_trial_bundle as bundle
    import family_trial_session as session


def need(v, msg):
    if not v:
        raise RuntimeError(msg)


def cmd(*args, allowed=(0,), timeout=15):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode not in allowed:
        raise RuntimeError("Required command failed: " + Path(args[0]).name)
    return p.stdout


def properties(unit, *keys):
    lines = cmd("systemctl", "show", unit, *sum((["-p", k] for k in keys), [])).splitlines()
    result = {}
    for line in lines:
        k,sep,v=line.partition("=")
        need(sep and k in keys and k not in result,"Invalid unit properties")
        result[k]=v
    need(set(result) == set(keys), "Incomplete unit properties")
    return result


def normalized_live_policy(data):
    need(isinstance(data, dict) and set(data) == {"nftables"} and isinstance(data["nftables"],list), "Invalid nftables document")
    seen_meta = False
    table = False
    chains = set()
    rules = {"input": [], "output": []}
    for obj in data["nftables"]:
        need(isinstance(obj,dict) and len(obj) == 1, "Invalid nftables object")
        k, body = next(iter(obj.items()))
        need(isinstance(body,dict),"Invalid nftables body")
        if k == "metainfo":
            need(not seen_meta and type(body.get("json_schema_version")) is int and body["json_schema_version"] == 1, "Invalid metadata")
            seen_meta = True
            continue
        b = {k: v for k, v in body.items() if k != "handle"}
        if k == "table":
            need(not table and b == {"family":"inet","name":pilot.TABLE}, "Unexpected table")
            table = True
        elif k == "chain":
            n = b.get("name")
            need(n in rules and n not in chains and b == {"family":"inet","table":pilot.TABLE,
                 "name":n,"type":"filter","hook":n,"prio":-5,"policy":"accept"}, "Unexpected chain")
            chains.add(n)
        elif k == "rule":
            n = b.get("chain")
            need(n in rules and set(b) == {"family","table","chain","expr"} and
                 b["family"] == "inet" and b["table"] == pilot.TABLE, "Unexpected rule")
            rules[n].append(audit.normalize_rule(b["expr"]))
        else:
            raise RuntimeError("Unexpected nftables object type")
    need(seen_meta and table and chains == set(rules), "Incomplete live firewall")
    return rules


def expected_policy(addr, wan, source, uid):
    m,p,meta=audit.match,audit.payload,audit.meta
    user=m(meta("skuid"),uid)
    dst=m(p("tcp","dport"),pilot.PORT)
    count={"counter":None}
    def reject(kind):return {"reject":{"type":kind,"expr":"port-unreachable"}}
    return {
        "input":[
            [m(p("ip","daddr"),str(addr)),dst,m(meta("iifname"),"eth0"),
             m(p("ip","saddr"),str(source)),count,{"accept":None}],
            [dst,count,{"drop":None}]],
        "output":[
            [user,m(meta("oifname"),"eth0","!="),count,reject("icmpx")],
            [user,m(meta("nfproto"),"ipv6"),count,reject("icmpv6")],
            [user,m(p("ip","daddr"),{"set":list(audit.expected_deny(wan))}),count,reject("icmp")]]
    }


def check():
    need(os.geteuid()==0,"Root required")
    root=pilot.BASE
    account=pwd.getpwnam(pilot.USER); group=grp.getgrnam(pilot.USER)
    need(account.pw_uid>0 and account.pw_gid>0 and account.pw_gid==group.gr_gid and
         account.pw_shell=="/usr/sbin/nologin" and account.pw_dir=="/nonexistent" and
         not group.gr_mem and all(u.pw_name==pilot.USER or
             (u.pw_uid!=account.pw_uid and u.pw_gid!=account.pw_gid) for u in pwd.getpwall())
         and all(g.gr_name==pilot.USER or (g.gr_gid!=account.pw_gid and pilot.USER not in g.gr_mem)
                 for g in grp.getgrall()),"Invalid dedicated identity")
    need(not root.is_symlink() and stat.S_ISDIR(root.lstat().st_mode) and root.stat().st_uid==0
         and root.stat().st_gid==account.pw_gid and stat.S_IMODE(root.stat().st_mode)==0o750,
         "Unsafe pilot directory")
    a=session.read_json(root/"admission.json")
    fields={"listen","lan","wan","source","port"}
    need(isinstance(a,dict) and set(a) in (fields,fields|{"platform"})
         and type(a["port"]) is int and a["port"]==pilot.PORT,"Invalid admission")
    fresh="platform" in a
    marker_value=b"familyvpn-pilot-prepared-v2\n" if fresh else b"familyvpn-pilot-prepared-v1\n"
    need(pilot.protected(root/"marker",0o600)==marker_value,"Invalid marker")
    addr,lan,wan,source=pilot.validate_endpoints(a["listen"],a["lan"],a["wan"],a["source"])
    trace=cmd("curl","--noproxy","*","--interface","eth0","-4","-fsS","--max-time","8",
              "https://www.cloudflare.com/cdn-cgi/trace")
    need(audit.parse_wan(trace)==wan,"WAN changed")
    route=json.loads(cmd("ip","-j","-4","route","get",str(source)))
    need(len(route)==1 and route[0].get("dev")=="eth0" and route[0].get("prefsrc")==str(addr),
         "Return route changed")
    rules,blocked=pilot.make_policy(addr,wan,source,account.pw_uid)
    need(pilot.protected(root/"isolation.nft",0o600).decode()==rules,"On-disk policy differs")
    config=json.loads(pilot.protected(root/"config.json",0o640))
    orig=json.loads(pilot.protected(stage.P/"config.json",0o640))
    ident=config["inbounds"][0]["settings"]["clients"][0]["id"]
    ca=pilot.protected(root/"ca.crt",0o640).decode()
    if fresh:
        old_ids=[x["id"] for x in orig["inbounds"][0]["settings"]["clients"]]
        expected=bundle.render(str(addr),str(lan),str(wan),str(source),account.pw_uid,
                               ident,ca,platform=a["platform"],previous_ids=old_ids)
        phone=json.loads(pilot.protected(root/"device.json",0o600))
        need(a==expected["admission"] and config==expected["config"] and
             phone==expected["profile"],"Independent trial materials differ")
        session.verify(root,pilot.UNIT)
    else:
        need(config==pilot.render_config(orig,addr,blocked,ident),"Pilot Xray config differs")
        local_phone=json.loads(pilot.protected(Path("/var/lib/familyvpn-mobile-lab/owner-ios.json"),0o600))
        phone=json.loads(pilot.protected(root/"owner-ios.json",0o600))
        need(phone==pilot.render_phone(local_phone,wan,ident,ca),"Pilot phone config differs")
    for n in ("server.crt","server.key","ca.crt","config.json"):
        s=(root/n).lstat()
        need(s.st_gid==account.pw_gid,"Unexpected pilot file group")
    cmd("openssl","verify","-CAfile",str(root/"ca.crt"),"-verify_hostname",
        pilot.CERT_NAME,str(root/"server.crt"))
    cmd("openssl","x509","-in",str(root/"server.crt"),"-checkend","3600","-noout")
    need(cmd("openssl","pkey","-in",str(root/"server.key"),"-pubout")==
         cmd("openssl","x509","-in",str(root/"server.crt"),"-pubkey","-noout"),
         "Pilot certificate and key do not match")
    cmd("openssl","x509","-in",str(root/"ca.crt"),"-checkend","3600","-noout")
    fw,svc=pilot.render_units(blocked)
    need(pilot.protected(pilot.UNIT/pilot.SERVICE,0o644).decode()==svc and
         pilot.protected(pilot.UNIT/pilot.FIREWALL,0o644).decode()==fw,"Unit files changed")
    keys=("User","Group","NoNewPrivileges","Restart","RuntimeMaxUSec","IPAddressDeny",
          "IPAddressAllow","RestrictNetworkInterfaces","FragmentPath","DropInPaths","Requires","BindsTo",
          "LoadState","UnitFileState","NeedDaemonReload")
    values=properties(pilot.SERVICE,*keys)
    need(all(values[k]==v for k,v in {
         "User":pilot.USER,"Group":pilot.USER,"NoNewPrivileges":"yes","Restart":"no",
         "RuntimeMaxUSec":"20min","IPAddressAllow":"","RestrictNetworkInterfaces":"eth0",
         "FragmentPath":str(pilot.UNIT/pilot.SERVICE),"DropInPaths":"",
         "LoadState":"loaded","UnitFileState":"static","NeedDaemonReload":"no"}.items()),"Effective unit differs")
    need(set(values["IPAddressDeny"].split())==set(blocked+["::/0"]) and
         pilot.FIREWALL in values["Requires"].split() and pilot.FIREWALL in values["BindsTo"].split(),
         "Effective unit isolation differs")
    fw_state=properties(pilot.FIREWALL,"ActiveState","FragmentPath","DropInPaths")
    need(fw_state=={"ActiveState":"active","FragmentPath":str(pilot.UNIT/pilot.FIREWALL),
                    "DropInPaths":""},"Firewall unit unavailable")
    live=json.loads(cmd("nft","-j","-s","list","table","inet",pilot.TABLE))
    need(json.dumps(normalized_live_policy(live),sort_keys=True)==
         json.dumps(expected_policy(addr,wan,source,account.pw_uid),sort_keys=True),
         "Live firewall differs")
    cmd("systemctl","is-active","familyvpn-stage","familyvpn-stage-firewall",
        "familyvpn-stage-guard.timer","ssh")
    return addr,account


def verify_listener(addr,account):
    for _ in range(50):
        v=properties(pilot.SERVICE,"ActiveState","MainPID")
        if v["ActiveState"]=="active" and int(v["MainPID"])>0:
            rows=cmd("ss","-H","-lnt","sport","=",":"+str(pilot.PORT)).splitlines()
            if len(rows)==1 and str(addr)+":"+str(pilot.PORT) in rows[0].split():
                status=Path("/proc")/v["MainPID"]/"status"
                ids=dict((l.split(":",1)[0],l.split(":",1)[1].split())
                         for l in status.read_text().splitlines() if l.startswith(("Uid:","Gid:")))
                need(ids=={"Uid":[str(account.pw_uid)]*4,"Gid":[str(account.pw_gid)]*4},
                     "Running process identity differs")
                return
        time.sleep(.2)
    raise RuntimeError("Expected pilot listener unavailable")


def stop():
    cmd("systemctl","stop",pilot.SERVICE,timeout=60)
    v=properties(pilot.SERVICE,"ActiveState","MainPID","ControlPID")
    need(v["ActiveState"] in ("inactive","failed") and v["MainPID"]=="0" and
         v["ControlPID"]=="0" and
         not cmd("ss","-H","-lnt","sport","=",":"+str(pilot.PORT)).strip() and
         not cmd("ss","-H","-tn","state","established","sport","=",":"+str(pilot.PORT)).strip(),
         "Pilot stop unconfirmed")


def claim_fresh_trial():
    a=session.read_json(pilot.BASE/"admission.json")
    need(isinstance(a,dict) and a.get("platform") in ("ios","android"),
         "Closed legacy pilot cannot be reused")
    session.claim(pilot.BASE,pilot.UNIT)


def clear_owned_marker(marker):
    marker.unlink(missing_ok=True)
    need(not marker.exists() and not marker.is_symlink(),"Pilot admission removal unconfirmed")


def admit():
    addr,account=check()
    need(properties(pilot.SERVICE,"ActiveState")["ActiveState"]=="inactive","Pilot already active")
    need(not cmd("ss","-H","-lnt","sport","=",":"+str(pilot.PORT)).strip(),"Pilot port occupied")
    cmd("runuser","-u",pilot.USER,"--",stage.XRAY,"run","-test","-config",str(pilot.BASE/"config.json"))
    marker=pilot.BASE/"admitted"
    if marker.exists() or marker.is_symlink():
        raise FileExistsError("Pre-existing pilot admission marker")
    # Consume before creating a marker or starting. A failed trial must be
    # re-provisioned; old owner-only v1 configurations remain read-only.
    claim_fresh_trial()
    fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    start_attempted=False
    try:
        try:
            message=b"single pilot admission\n"
            need(os.write(fd,message)==len(message),"Incomplete pilot admission marker")
            os.fsync(fd)
        finally:
            os.close(fd)
        start_attempted=True
        cmd("systemctl","start",pilot.SERVICE,timeout=60)
        verify_listener(addr,account)
        check()
        clear_owned_marker(marker)
    except BaseException:
        # Try removal even if writing or the subsequent start failed. Never
        # skip the stop attempt because removal failed. O_EXCL means only the
        # marker we created is removed.
        try:
            clear_owned_marker(marker)
        finally:
            if start_attempted:stop()
        raise
    print("PILOT_RUNTIME_ADMITTED_AND_LISTENING",flush=True)
    print("SINGLE_USE_ADMISSION_REMOVED",flush=True)


def guard():
    # The independent 20-minute service runtime limit remains effective even
    # if this periodic detector is interrupted.
    while properties(pilot.SERVICE,"ActiveState")["ActiveState"]=="active":
        try:
            addr,account=check()
            verify_listener(addr,account)
            print("PILOT_GUARD_PASS",flush=True)
        except Exception:
            print("PILOT_GUARD_MISMATCH_STOPPING",flush=True)
            stop()
            return
        time.sleep(20)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("check","admit","guard"))
    a=parser.parse_args()
    try:
        if a.mode=="check":
            check();print("PILOT_RUNTIME_POLICY_CHECK: PASS",flush=True)
        elif a.mode=="admit":admit()
        else:guard()
    except Exception:
        if a.mode=="guard":
            try:stop()
            except Exception:print("PILOT_STOP_NOT_CONFIRMED",flush=True)
        raise SystemExit("PILOT_RUNTIME_CHECK_FAILED; no sensitive details printed") from None

if __name__=="__main__":main()
