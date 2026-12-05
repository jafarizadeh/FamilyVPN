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
import re
from decimal import Decimal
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


operation_lock=session.operation_lock


class WanObservationUnavailable(RuntimeError):
    """Suspend connectivity while retaining the approved absolute lease."""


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
            rules[n].append(normalize_pilot_rule(b["expr"]))
        else:
            raise RuntimeError("Unexpected nftables object type")
    need(seen_meta and table and chains == set(rules), "Incomplete live firewall")
    return rules



def normalize_pilot_rule(expr):
    # Preserve the legacy normalization and add only the reviewed inline
    # source-denial set used by explicit authenticated roaming.
    result=[]
    for item in audit.normalize_rule(expr):
        if isinstance(item,dict) and set(item)=={"match"}:
            match=item["match"]
            if (isinstance(match,dict) and set(match)=={"op","left","right"} and
                match["left"]==audit.payload("ip","saddr") and
                isinstance(match["right"],dict) and set(match["right"])=={"set"}):
                item=audit.match(match["left"],
                    {"set":list(audit.network_set(match["right"]["set"]))},match["op"])
        result.append(item)
    return result


def expected_policy(addr,wan,source,uid,*,access_policy=pilot.ACCESS_SINGLE_IPV4):
    access_policy=pilot.validate_access_policy(access_policy)
    m,p,meta=audit.match,audit.payload,audit.meta
    user=m(meta("skuid"),uid)
    dst=m(p("tcp","dport"),pilot.PORT)
    count={"counter":None}
    def reject(kind):return {"reject":{"type":kind,"expr":"port-unreachable"}}
    if access_policy==pilot.ACCESS_PUBLIC_IPV4:
        need(source is None,"Roaming access has no fixed source")
        incoming=[
            [m(p("ip","daddr"),str(addr)),dst,m(meta("iifname"),"eth0"),
             m(p("ip","saddr"),{"set":list(audit.network_set(pilot.roaming_source_deny(wan)))}),
             count,{"drop":None}],
            [m(p("ip","daddr"),str(addr)),dst,m(meta("iifname"),"eth0"),count,{"accept":None}],
            [dst,count,{"drop":None}]]
    else:
        need(source is not None,"Fixed-source access requires a source")
        incoming=[
            [m(p("ip","daddr"),str(addr)),dst,m(meta("iifname"),"eth0"),
             m(p("ip","saddr"),str(source)),count,{"accept":None}],
            [dst,count,{"drop":None}]]
    return {
        "input":incoming,
        "output":[
            [user,m(meta("oifname"),"eth0","!="),count,reject("icmpx")],
            [user,m(meta("nfproto"),"ipv6"),count,reject("icmpv6")],
            [user,m(p("ip","daddr"),{"set":list(audit.expected_deny(wan))}),count,reject("icmp")]]
    }


def validate_baseline(record):
    need(isinstance(record,dict) and set(record)=={"version","stage_state"} and
         type(record["version"]) is int and record["version"]==1 and
         record["stage_state"] in ("active","inactive"),"Invalid preserved baseline")
    return record["stage_state"]


def check_baseline_state(record):
    state=validate_baseline(record)
    values=properties(stage.SERVICE,"ActiveState","MainPID","ControlPID")
    need(set(values)=={"ActiveState","MainPID","ControlPID"} and
         values["ActiveState"]==state and values["ControlPID"]=="0" and
         values["MainPID"].isascii() and values["MainPID"].isdigit() and
         ((state=="inactive" and values["MainPID"]=="0") or
          (state=="active" and int(values["MainPID"])>0)),"Preserved stage state changed")
    # is-active with several units succeeds if ANY is active; require each.
    for unit in ("familyvpn-stage-firewall","familyvpn-stage-guard.timer","ssh"):
        cmd("systemctl","is-active",unit)


def capture_baseline():
    state=properties(stage.SERVICE,"ActiveState")["ActiveState"]
    record={"version":1,"stage_state":state}
    check_baseline_state(record)
    return record


def check_baseline(root):
    # This file is root-only and part of the session fingerprint. Never capture
    # a new baseline during runtime checking to make a mismatch disappear.
    check_baseline_state(session.read_json(root/"baseline.json"))



def extended_settings(admission):
    if "runtime_seconds" not in admission:return False,None
    need(admission["runtime_seconds"]==pilot.EXTENDED_RUNTIME_SECONDS and
         type(admission["runtime_seconds"]) is int,"Invalid extended duration")
    return True,pilot.validate_runtime_dir(admission.get("runtime_dir"))


def trusted_runtime_directory(value):
    path=Path(pilot.validate_runtime_dir(value))
    need(path.resolve()==path,"Managed runtime symlink is forbidden")
    for folder in (path,*path.parents):
        st=folder.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_mode&0o001,
             "Writable managed runtime directory")
    needed=("pilot_runtime.py","prepare_external_pilot.py","family_trial_bundle.py",
            "family_trial_session.py","private_stage.py","check_private_stage.py",
            "external_client_profile.py")
    for name in needed:
        target=path/name
        st=target.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and
             not st.st_mode&0o022 and st.st_mode&0o004,"Unsafe managed runtime module")
    need(path.stat().st_mode&0o001,"Managed runtime must be executable by the service")


def observe_wan(wan,*,allow_unavailable=False,literal=False):
    endpoint="https://1.1.1.1/cdn-cgi/trace" if literal else "https://www.cloudflare.com/cdn-cgi/trace"
    try:
        trace=cmd("curl","--noproxy","*","--interface","eth0","-4","-fsS","--max-time","8",
                  endpoint)
        observed=audit.parse_wan(trace)
    except (RuntimeError,ValueError,subprocess.TimeoutExpired):
        if not allow_unavailable:raise
        return False
    need(observed==wan,"WAN changed")
    return True


def timespan_seconds(value):
    need(isinstance(value,str),"Invalid systemd duration")
    tokens=re.findall(r"(\d+(?:\.\d+)?)(us|ms|min|s|h|d|w)",value)
    need(tokens and "".join(a+b for a,b in tokens)==value.replace(" ",""),"Invalid systemd duration")
    factors={"us":Decimal("0.000001"),"ms":Decimal("0.001"),"s":1,"min":60,
             "h":3600,"d":86400,"w":604800}
    return sum(Decimal(a)*factors[b] for a,b in tokens)



def check_return_route(addr,source,*,access_policy=pilot.ACCESS_SINGLE_IPV4):
    access_policy=pilot.validate_access_policy(access_policy)
    if access_policy==pilot.ACCESS_PUBLIC_IPV4:
        need(source is None,"Roaming access has no fixed client source")
        defaults=json.loads(cmd("ip","-j","-4","route","show","default"))
        need(isinstance(defaults,list) and defaults,"Missing IPv4 default route")
        for entry in defaults:
            need(isinstance(entry,dict) and entry.get("dst") in ("default","0.0.0.0/0") and
                 entry.get("type","unicast")=="unicast" and
                 type(entry.get("metric",0)) is int and entry.get("metric",0)>=0,
                 "Unexpected default route")
        lowest=min(entry.get("metric",0) for entry in defaults)
        preferred=[entry for entry in defaults if entry.get("metric",0)==lowest]
        need(len(preferred)==1 and preferred[0].get("dev")=="eth0",
             "Roaming return default changed")
        target=pilot.ROAMING_ROUTE_PROBE
    else:
        need(source is not None,"Fixed-source access requires a source")
        target=str(source)
    route=json.loads(cmd("ip","-j","-4","route","get",target))
    need(isinstance(route,list) and len(route)==1 and isinstance(route[0],dict) and
         route[0].get("dev")=="eth0" and route[0].get("prefsrc")==str(addr),
         "Return route changed")

def check(*,allow_unavailable_wan=False):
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
    roaming_fields=(fields-{"source"})|{"platform","runtime_seconds","runtime_dir","access_policy"}
    need(isinstance(a,dict) and set(a) in (fields,fields|{"platform"},
         fields|{"platform","runtime_seconds","runtime_dir"},roaming_fields)
         and type(a["port"]) is int and a["port"]==pilot.PORT,"Invalid admission")
    access_policy=pilot.validate_access_policy(a.get("access_policy",pilot.ACCESS_SINGLE_IPV4))
    roaming=access_policy==pilot.ACCESS_PUBLIC_IPV4
    need(roaming==("access_policy" in a),"Unexpected access policy field")
    fresh="platform" in a
    extended,runtime_dir=extended_settings(a)
    need(not roaming or extended,"Roaming requires an extended trial")
    need(not allow_unavailable_wan or extended,"WAN outage tolerance is extended-trial only")
    if extended:trusted_runtime_directory(runtime_dir)
    marker_value=(b"familyvpn-pilot-prepared-v4\n" if roaming else
                  b"familyvpn-pilot-prepared-v3\n" if extended else
                  b"familyvpn-pilot-prepared-v2\n" if fresh else b"familyvpn-pilot-prepared-v1\n")
    need(pilot.protected(root/"marker",0o600)==marker_value,"Invalid marker")
    if roaming:
        addr,lan,wan=pilot.validate_roaming_endpoints(a["listen"],a["lan"],a["wan"])
        source=None
    else:
        addr,lan,wan,source=pilot.validate_endpoints(a["listen"],a["lan"],a["wan"],a["source"])
    wan_observed=observe_wan(wan,allow_unavailable=allow_unavailable_wan,literal=extended)
    check_return_route(addr,source,access_policy=access_policy)
    rules,blocked=pilot.make_policy(addr,wan,source,account.pw_uid,access_policy=access_policy)
    need(pilot.protected(root/"isolation.nft",0o600).decode()==rules,"On-disk policy differs")
    config=json.loads(pilot.protected(root/"config.json",0o640))
    orig=json.loads(pilot.protected(stage.P/"config.json",0o640))
    ident=config["inbounds"][0]["settings"]["clients"][0]["id"]
    ca=pilot.protected(root/"ca.crt",0o640).decode()
    if fresh:
        old_ids=[x["id"] for x in orig["inbounds"][0]["settings"]["clients"]]
        expected=bundle.render(str(addr),str(lan),str(wan),None if roaming else str(source),account.pw_uid,
                               ident,ca,platform=a["platform"],previous_ids=old_ids,
                               runtime_seconds=a.get("runtime_seconds",pilot.DEFAULT_RUNTIME_SECONDS),
                               runtime_dir=runtime_dir,access_policy=access_policy)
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
    cert_remaining=str(session.remaining_runtime(root)+3600) if extended else "3600"
    cmd("openssl","x509","-in",str(root/"server.crt"),"-checkend",cert_remaining,"-noout")
    need(cmd("openssl","pkey","-in",str(root/"server.key"),"-pubout")==
         cmd("openssl","x509","-in",str(root/"server.crt"),"-pubkey","-noout"),
         "Pilot certificate and key do not match")
    cmd("openssl","x509","-in",str(root/"ca.crt"),"-checkend",cert_remaining,"-noout")
    fw,svc=pilot.render_units(blocked,
        runtime_seconds=a.get("runtime_seconds",pilot.DEFAULT_RUNTIME_SECONDS),runtime_dir=runtime_dir)
    need(pilot.protected(pilot.UNIT/pilot.SERVICE,0o644).decode()==svc and
         pilot.protected(pilot.UNIT/pilot.FIREWALL,0o644).decode()==fw,"Unit files changed")
    keys=("User","Group","NoNewPrivileges","Restart","RuntimeMaxUSec","IPAddressDeny",
          "IPAddressAllow","RestrictNetworkInterfaces","FragmentPath","DropInPaths","Requires","BindsTo",
          "LoadState","UnitFileState","NeedDaemonReload")
    values=properties(pilot.SERVICE,*keys)
    expected_values={
         "User":pilot.USER,"Group":pilot.USER,"NoNewPrivileges":"yes",
         "Restart":"on-failure" if extended else "no",
         "IPAddressAllow":"","RestrictNetworkInterfaces":"eth0",
         "FragmentPath":str(pilot.UNIT/pilot.SERVICE),"DropInPaths":"",
         "LoadState":"loaded","NeedDaemonReload":"no"}
    need(all(values[k]==v for k,v in expected_values.items()) and
         timespan_seconds(values["RuntimeMaxUSec"])==a.get("runtime_seconds",pilot.DEFAULT_RUNTIME_SECONDS)
         and values["UnitFileState"] in (("enabled","disabled") if extended else ("static",)),
         "Effective unit differs")
    if extended:
        need(pilot.GUARD in values["Requires"].split() and pilot.GUARD in values["BindsTo"].split(),
             "Managed guard dependency differs")
        support=pilot.render_support_units(runtime_dir)
        need(pilot.protected(pilot.UNIT/pilot.GUARD,0o644).decode()==support[pilot.GUARD],
             "Managed guard unit changed")
        guard_values=properties(pilot.GUARD,"FragmentPath","DropInPaths","LoadState",
                                "NeedDaemonReload","UnitFileState","User","Group","Restart")
        need(all(guard_values[k]==v for k,v in {
            "FragmentPath":str(pilot.UNIT/pilot.GUARD),"DropInPaths":"","LoadState":"loaded",
            "NeedDaemonReload":"no","User":"","Group":"","Restart":"on-failure"}.items()) and
            guard_values["UnitFileState"] in ("enabled","disabled"),"Effective managed guard differs")
    need(set(values["IPAddressDeny"].split())==set(blocked+["::/0"]) and
         pilot.FIREWALL in values["Requires"].split() and pilot.FIREWALL in values["BindsTo"].split(),
         "Effective unit isolation differs")
    fw_state=properties(pilot.FIREWALL,"ActiveState","FragmentPath","DropInPaths")
    need(fw_state=={"ActiveState":"active","FragmentPath":str(pilot.UNIT/pilot.FIREWALL),
                    "DropInPaths":""},"Firewall unit unavailable")
    live=json.loads(cmd("nft","-j","-s","list","table","inet",pilot.TABLE))
    need(json.dumps(normalized_live_policy(live),sort_keys=True)==
         json.dumps(expected_policy(addr,wan,source,account.pw_uid,access_policy=access_policy),sort_keys=True),
         "Live firewall differs")
    if fresh:
        check_baseline(root)
    else:
        cmd("systemctl","is-active","familyvpn-stage","familyvpn-stage-firewall",
            "familyvpn-stage-guard.timer","ssh")
    if not wan_observed:
        raise WanObservationUnavailable("WAN observation temporarily unavailable")
    return addr,account


def verify_listener(addr,account,*,managed=False):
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
                if managed:verify_managed_socket(addr,account)
                return
        time.sleep(.2)
    raise RuntimeError("Expected pilot listener unavailable")



def verify_managed_socket(addr,account):
    # The seven-day MainPID is timeout. Bind the actual listening child to the
    # expected dedicated identity and the same systemd unit cgroup as well.
    rows=cmd("ss","-H","-lntp","sport","=",":"+str(pilot.PORT)).splitlines()
    need(len(rows)==1 and str(addr)+":"+str(pilot.PORT) in rows[0].split(),
         "Managed socket differs")
    pids=set(re.findall(r"\bpid=(\d+)",rows[0]))
    need(len(pids)==1,"Ambiguous managed listener")
    pid=next(iter(pids))
    status=Path("/proc")/pid/"status"
    ids=dict((l.split(":",1)[0],l.split(":",1)[1].split())
             for l in status.read_text().splitlines() if l.startswith(("Uid:","Gid:")))
    need(ids=={"Uid":[str(account.pw_uid)]*4,"Gid":[str(account.pw_gid)]*4},
         "Listening process identity differs")
    group=properties(pilot.SERVICE,"ControlGroup")["ControlGroup"]
    need(group.startswith("/") and group!="/","Invalid managed control group")
    groups=[line.split(":",2)[2] for line in (Path("/proc")/pid/"cgroup").read_text().splitlines()
            if line.count(":")==2]
    need(group in groups,"Listening process belongs to another unit")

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



def managed_admission():
    a=session.read_json(pilot.BASE/"admission.json")
    extended,_=extended_settings(a)
    need(extended,"Seven-day trial required")
    return a


def require_run_claim():
    managed_admission()
    need((pilot.BASE/"consumed").exists(),"Run admission has not occurred")
    return session.verify(pilot.BASE,pilot.UNIT)


def within_window():
    with operation_lock(exclusive=False):
        require_run_claim()


def start_check():
    with operation_lock(exclusive=False):
        require_run_claim()
        check()
    print("PILOT_MANAGED_START_CHECK_PASS",flush=True)


def run_deadline():
    """Unprivileged launcher; trusted root-written claim contains no credential."""
    account=pwd.getpwnam(pilot.USER)
    need(os.geteuid()==account.pw_uid and os.getegid()==account.pw_gid and account.pw_uid>0,
         "Dedicated runtime identity required")
    claim=session.read_run_claim(pilot.BASE)
    end=session.validate_run_claim(claim,now=int(time.time()))
    remaining=end-time.time()
    if remaining<=0:raise session.TrialExpired("Trial interval expired")
    need(remaining<=pilot.EXTENDED_RUNTIME_SECONDS,"Invalid remaining run interval")
    # GNU timeout applies a monotonic cap for this activation. A restart reads
    # the same absolute end again; it never receives another seven days.
    os.execv("/usr/bin/timeout",["timeout","--signal=TERM","--kill-after=5s",
             format(remaining,".3f")+"s",stage.XRAY,"run","-config",str(pilot.BASE/"config.json")])


def make_admission_marker(marker):
    fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        message=b"single pilot admission\n"
        need(os.write(fd,message)==len(message),"Incomplete pilot admission marker")
        os.fsync(fd)
    except BaseException:
        # The exclusive open succeeded: this function owns this new marker.
        # If open itself fails, never unlink another operation's marker.
        clear_owned_marker(marker)
        raise
    finally:
        os.close(fd)


def finish_managed():
    """Explicit stop keeps the consumed lease and all firewall isolation."""
    cmd("systemctl","disable",pilot.SERVICE,pilot.GUARD)
    # Stop the supervisor first so it cannot resume a temporarily inactive main.
    cmd("systemctl","stop",pilot.GUARD,timeout=60)
    stop()
    gv=properties(pilot.GUARD,"ActiveState","MainPID","ControlPID")
    need(gv["ActiveState"] in ("inactive","failed") and gv["MainPID"]=="0" and
         gv["ControlPID"]=="0","Managed guard stop unconfirmed")
    print("PILOT_MANAGED_STOPPED_AND_DISABLED",flush=True)


def admit_managed():
    marker=pilot.BASE/"admitted"
    claimed=False;marker_owned=False
    try:
        # Only the durable claim/marker transaction takes the exclusive lock.
        # ExecCondition/ExecStartPre acquire shared locks after this block.
        with operation_lock(exclusive=True):
            managed_admission()
            addr,account=check()
            need(properties(pilot.SERVICE,"ActiveState")["ActiveState"]=="inactive",
                 "Pilot already active")
            need(properties(pilot.GUARD,"ActiveState")["ActiveState"]=="inactive",
                 "Managed guard already active")
            need(not cmd("ss","-H","-lnt","sport","=",":"+str(pilot.PORT)).strip(),
                 "Pilot port occupied")
            need(not marker.exists() and not marker.is_symlink(),"Pre-existing pilot admission marker")
            cmd("runuser","-u",pilot.USER,"--",stage.XRAY,"run","-test","-config",
                str(pilot.BASE/"config.json"))
            session.claim(pilot.BASE,pilot.UNIT);claimed=True
            make_admission_marker(marker);marker_owned=True
        cmd("systemctl","enable",pilot.SERVICE,pilot.GUARD)
        cmd("systemctl","start",pilot.SERVICE,timeout=60)
        verify_listener(addr,account,managed=True)
        with operation_lock(exclusive=False):
            check()
            need(properties(pilot.GUARD,"ActiveState")["ActiveState"]=="active",
                 "Managed guard unavailable")
        clear_owned_marker(marker)
    except BaseException:
        if claimed:
            try:finish_managed()
            finally:
                if marker_owned:clear_owned_marker(marker)
        raise
    print("PILOT_SEVEN_DAY_ADMITTED_AND_LISTENING",flush=True)
    print("ABSOLUTE_DEADLINE_RETAINED_ACROSS_RESTARTS",flush=True)


def resume_managed():
    # Authorized continuation consumes no second claim and cannot extend time.
    with operation_lock(exclusive=False):
        require_run_claim()
        addr,account=check()
        need(not (pilot.BASE/"admitted").exists(),"Admission is still in progress")
    cmd("systemctl","enable",pilot.SERVICE,pilot.GUARD)
    cmd("systemctl","start",pilot.SERVICE,timeout=60)
    verify_listener(addr,account,managed=True)
    print("PILOT_MANAGED_RESUMED_WITH_EXISTING_DEADLINE",flush=True)


def guard_managed():
    """Managed restart/reboot supervision; no SSH session is needed."""
    while True:
        restart_main=False
        try:
            with operation_lock(exclusive=False):
                require_run_claim()
                # A failed WAN observation is availability evidence, not proof
                # of a changed WAN. All local policy/identity checks still run.
                addr,account=check(allow_unavailable_wan=True)
                state=properties(pilot.SERVICE,"ActiveState")["ActiveState"]
                need(state in ("active","activating","deactivating","inactive","failed"),
                     "Unexpected pilot state")
                if state=="active":verify_listener(addr,account,managed=True)
                elif state in ("inactive","failed") and not (pilot.BASE/"admitted").exists():
                    restart_main=True
            # Startup checks take their own shared lock, so never start while
            # holding the operation lock (including admission's exclusive one).
            if restart_main:
                cmd("systemctl","--no-block","start",pilot.SERVICE)
            print("PILOT_MANAGED_GUARD_PASS",flush=True)
        except BlockingIOError:
            print("PILOT_MANAGED_GUARD_OPERATION_BUSY",flush=True)
        except WanObservationUnavailable:
            # Keep the supervisor and absolute lease; never continue with an
            # unverified WAN deny. A later healthy check may resume the main.
            stop()
            print("PILOT_WAN_UNAVAILABLE_SUSPENDED_RETRYING",flush=True)
        except Exception as error:
            print("PILOT_TRIAL_EXPIRED" if isinstance(error,session.TrialExpired)
                  else "PILOT_GUARD_MISMATCH_STOPPING",flush=True)
            # Do not stop our own service synchronously; return cleanly after
            # disabling boot/restart continuation and stopping the main.
            cmd("systemctl","disable",pilot.SERVICE,pilot.GUARD)
            stop()
            return
        time.sleep(20)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("check","admit","guard","guard-managed","within-window",
                                       "start-check","run","resume","finish"))
    a=parser.parse_args()
    try:
        if a.mode=="run":
            try:run_deadline()
            except session.TrialExpired:raise SystemExit(78) from None
        elif a.mode=="within-window":
            try:within_window()
            except Exception:raise SystemExit(1) from None
        elif a.mode=="start-check":start_check()
        elif a.mode=="guard-managed":guard_managed()
        elif a.mode=="resume":resume_managed()
        elif a.mode=="finish":
            managed_admission();finish_managed()
        elif a.mode=="admit" and extended_settings(session.read_json(pilot.BASE/"admission.json"))[0]:
            admit_managed()
        else:
            with operation_lock(exclusive=a.mode=="admit"):
                if a.mode=="check":
                    check();print("PILOT_RUNTIME_POLICY_CHECK: PASS",flush=True)
                elif a.mode=="admit":admit()
                else:guard()
    except Exception:
        if a.mode in ("guard","guard-managed"):
            try:stop()
            except Exception:print("PILOT_STOP_NOT_CONFIRMED",flush=True)
        raise SystemExit("PILOT_RUNTIME_CHECK_FAILED; no sensitive details printed") from None


if __name__=="__main__":main()
