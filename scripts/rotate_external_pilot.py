#!/usr/bin/env python3
"""Prepare TLS material, then rotate a CLOSED, INACTIVE dedicated pilot.

No router operations, admission, service start, restart, or enablement. Run
only on the authorized Pi after operator verification that both forwards are
closed. A certificate kit needs no phone/source information; prepare-client
reserves a stable UUID for a chosen platform/Core without any source policy.
Rotation requires a protected request and preserves the entire retired trial.
Runtime/admission and this CLI share an exclusive operation lock.
"""
import argparse
import copy
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import ssl
import stat
import time
import uuid

if __package__:
    from . import pilot_runtime as runtime
    from . import family_trial_session as session
    from . import family_trial_bundle as bundle
    from .generate_client_profile import core_version
else:
    import pilot_runtime as runtime
    import family_trial_session as session
    import family_trial_bundle as bundle
    from generate_client_profile import core_version

pilot=runtime.pilot
stage=runtime.stage
KIT=Path("/etc/familyvpn-pilot-certificate-candidate")
HISTORY=Path("/etc/familyvpn-pilot-history")
KIT_FILES={"ca.crt","server.crt","server.key","certificate-kit.json"}
CLIENT_RECORD="client-record.json"
UNIT_NAMES=(pilot.SERVICE,pilot.FIREWALL)
DEFAULT_RUNTIME=1200
EXTENDED_RUNTIME=604800


def trial_runtime(value):
    need(type(value) is int and value in (DEFAULT_RUNTIME,EXTENDED_RUNTIME),
         "Invalid trial runtime")
    return value


def certificate_remaining(runtime_seconds):
    duration=trial_runtime(runtime_seconds)
    return session.MAX_LIFETIME+3600+(duration if duration==EXTENDED_RUNTIME else 0)


def validate_kit_metadata(meta):
    fields={"version","created_unix","expires_unix","validity_hours","server_name"}
    need(isinstance(meta,dict) and type(meta.get("version")) is int,
         "Invalid certificate kit metadata")
    if meta["version"]==1:
        need(set(meta)==fields and type(meta["validity_hours"]) is int and
             meta["validity_hours"]==48,"Invalid legacy certificate kit metadata")
    else:
        need(meta["version"]==2 and set(meta)==fields|{"runtime_seconds"} and
             trial_runtime(meta["runtime_seconds"])==EXTENDED_RUNTIME and
             type(meta["validity_hours"]) is int and meta["validity_hours"]==192,
             "Invalid extended certificate kit metadata")
    need(type(meta["created_unix"]) is int and type(meta["expires_unix"]) is int and
         0<=meta["created_unix"]<meta["expires_unix"] and
         meta["server_name"]==pilot.CERT_NAME,"Invalid certificate kit metadata")
    return dict(meta)


def need(value,message):
    if not value: raise RuntimeError(message)


def durable_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def safe_directory(path,mode,gid):
    s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_gid==gid and
         stat.S_IMODE(s.st_mode)==mode,"Unsafe protected directory")


def make_directory(path,mode,gid):
    path.mkdir(mode=mode)
    os.chown(path,0,gid)
    path.chmod(mode)
    durable_directory(path.parent)


def account():
    need(os.geteuid()==0,"Root required")
    a=pwd.getpwnam(pilot.USER); g=grp.getgrnam(pilot.USER)
    need(a.pw_uid>0 and a.pw_gid>0 and a.pw_gid==g.gr_gid and
         a.pw_shell=="/usr/sbin/nologin" and a.pw_dir=="/nonexistent" and
         not g.gr_mem and all(u.pw_name==pilot.USER or
             (u.pw_uid!=a.pw_uid and u.pw_gid!=a.pw_gid) for u in pwd.getpwall()) and
         all(x.gr_name==pilot.USER or (x.gr_gid!=a.pw_gid and pilot.USER not in x.gr_mem)
             for x in grp.getgrall()),"Invalid dedicated identity")
    return a


def history_operation():
    if not HISTORY.exists(): make_directory(HISTORY,0o700,0)
    safe_directory(HISTORY,0o700,0)
    need(HISTORY.stat().st_dev==pilot.BASE.parent.stat().st_dev,
         "History must share the pilot filesystem")
    path=HISTORY/(time.strftime("rotation-%Y%m%dT%H%M%SZ-",time.gmtime())+uuid.uuid4().hex)
    make_directory(path,0o700,0)
    return path


def write_json(path,value,mode=0o600,gid=0):
    pilot.write(path,json.dumps(value,sort_keys=True,indent=2)+"\n",mode,gid)


def validate_request(value):
    fields={"listen","lan","wan","source","platform"}
    need(isinstance(value,dict) and set(value) in (fields,fields|{"runtime_seconds"}),
         "Invalid rotation request fields")
    pilot.validate_endpoints(value["listen"],value["lan"],value["wan"],value["source"])
    need(value["platform"] in ("android","ios"),"Unknown phone platform")
    trial_runtime(value.get("runtime_seconds",DEFAULT_RUNTIME))
    return dict(value)


def kit_file_names(path):
    names={p.name for p in path.iterdir()}
    need(names in (KIT_FILES,KIT_FILES|{CLIENT_RECORD}),"Unexpected certificate kit contents")
    return names


def ca_digest(path):
    return hashlib.sha256(pilot.protected(path/"ca.crt",0o640)).hexdigest()


def validate_client_record(value,digest,*,request=None,runtime_seconds=None):
    """Validate a reservation, never an authorization or server registration."""
    fields={"version","uuid","platform","core_version","wan","port","server_name","ca_sha256"}
    need(isinstance(value,dict) and type(value.get("version")) is int,
         "Invalid client reservation")
    if value["version"]==1:
        need(set(value)==fields,"Invalid legacy client reservation")
        reserved_runtime=DEFAULT_RUNTIME
    else:
        need(value["version"]==2 and set(value)==fields|{"runtime_seconds"},
             "Invalid client reservation")
        reserved_runtime=trial_runtime(value["runtime_seconds"])
        need(reserved_runtime==EXTENDED_RUNTIME,"Invalid extended client reservation")
    bundle.canonical_uuid(value["uuid"])
    need(value["platform"] in ("android","ios"),"Invalid reserved platform")
    need(core_version(value["core_version"])==value["core_version"],"Noncanonical reserved Core")
    need(str(pilot.global_v4(value["wan"]))==value["wan"],"Invalid reserved endpoint")
    need(type(value["port"]) is int and value["port"]==pilot.PORT and
         value["server_name"]==pilot.CERT_NAME,"Reserved TLS contract differs")
    need(isinstance(digest,str) and len(digest)==64 and
         all(c in "0123456789abcdef" for c in digest) and
         value["ca_sha256"]==digest,"Reserved CA changed")
    if runtime_seconds is not None:
        need(reserved_runtime==trial_runtime(runtime_seconds),"Reserved trial duration changed")
    if request is not None:
        need(value["platform"]==request["platform"] and value["wan"]==request["wan"] and
             reserved_runtime==trial_runtime(request.get("runtime_seconds",DEFAULT_RUNTIME)),
             "Rotation does not match the reserved client")
    return dict(value)


def read_client_record(path,*,request=None,runtime_seconds=None):
    record=path/CLIENT_RECORD
    if not record.exists() and not record.is_symlink():return None
    return validate_client_record(session.read_json(record),ca_digest(path),request=request,
                                  runtime_seconds=runtime_seconds)


def trial_identifier(record,previous_ids):
    ident=str(uuid.uuid4()) if record is None else record["uuid"]
    ident=bundle.canonical_uuid(ident)
    need(ident not in previous_ids,"Trial identity was already used")
    return ident


def prepare_client(*,platform,target_core,wan_file=None,runtime_seconds=DEFAULT_RUNTIME):
    """Reserve one UUID for export now and consumption by a later rotation.

    No source, session, consumed marker, live profile, unit or firewall changes.
    Callers using this API directly must hold session.operation_lock().
    """
    duration=trial_runtime(runtime_seconds)
    need(platform in ("android","ios"),"Unknown phone platform")
    target=core_version(target_core)
    a=account()
    validate_kit(KIT,a.pw_gid,runtime_seconds=duration)
    if wan_file is None:
        trace=runtime.cmd("curl","--noproxy","*","--interface","eth0","-4","-fsS","--max-time","8",
                          "https://www.cloudflare.com/cdn-cgi/trace")
        wan=str(runtime.audit.parse_wan(trace))
    else:
        raw=pilot.protected(Path(wan_file).expanduser(),0o600)
        need(len(raw)<=64,"Invalid private WAN input")
        wan=str(pilot.global_v4(raw.decode("ascii").strip()))
    wan=str(pilot.global_v4(wan))
    digest=ca_digest(KIT)
    existing=read_client_record(KIT,runtime_seconds=duration)
    if existing is not None:
        expected=dict(existing,platform=platform,core_version=target,wan=wan,
                      port=pilot.PORT,server_name=pilot.CERT_NAME,ca_sha256=digest)
        need(existing==expected,"Client reservation already binds a different contract")
        return existing
    record={"version":1,"uuid":str(uuid.uuid4()),"platform":platform,"core_version":target,
            "wan":wan,"port":pilot.PORT,"server_name":pilot.CERT_NAME,"ca_sha256":digest}
    if duration==EXTENDED_RUNTIME:
        record.update(version=2,runtime_seconds=duration)
    validate_client_record(record,digest,runtime_seconds=duration)
    write_json(KIT/CLIENT_RECORD,record)
    durable_directory(KIT)
    return record


def validate_kit(path,gid,*,remaining=None,runtime_seconds=None):
    safe_directory(path,0o750,gid)
    kit_file_names(path)
    meta=validate_kit_metadata(session.read_json(path/"certificate-kit.json"))
    duration=meta.get("runtime_seconds",DEFAULT_RUNTIME)
    if runtime_seconds is not None:
        need(duration==trial_runtime(runtime_seconds),"Certificate kit trial duration differs")
    minimum=certificate_remaining(duration)
    if remaining is None:remaining=minimum
    need(type(remaining) is int and remaining>=minimum,"Insufficient certificate validation horizon")
    for name in ("ca.crt","server.crt","server.key"):
        pilot.protected(path/name,0o640)
        need((path/name).stat().st_gid==gid,"Wrong certificate group")
    runtime.cmd("openssl","verify","-CAfile",str(path/"ca.crt"),"-verify_hostname",
                pilot.CERT_NAME,str(path/"server.crt"))
    expiries=[]
    for name in ("ca.crt","server.crt"):
        runtime.cmd("openssl","x509","-in",str(path/name),"-checkend",str(remaining),"-noout")
        end=runtime.cmd("openssl","x509","-in",str(path/name),"-enddate","-noout").strip()
        need(end.startswith("notAfter="),"Missing certificate expiry")
        expiries.append(int(ssl.cert_time_to_seconds(end.split("=",1)[1])))
    need(min(expiries)==meta["expires_unix"],"Certificate expiry metadata differs")
    need(runtime.cmd("openssl","pkey","-in",str(path/"server.key"),"-pubout")==
         runtime.cmd("openssl","x509","-in",str(path/"server.crt"),"-pubkey","-noout"),
         "Certificate key mismatch")
    read_client_record(path,runtime_seconds=duration)
    return meta


def prepare_certificates(*,retire_existing=False,runtime_seconds=DEFAULT_RUNTIME):
    duration=trial_runtime(runtime_seconds)
    validity_hours=192 if duration==EXTENDED_RUNTIME else 48
    days=str(validity_hours//24)
    a=account()
    if KIT.exists() or KIT.is_symlink():
        need(retire_existing,"A certificate kit already exists")
        # Expired recognized material is preserved, never silently overwritten.
        safe_directory(KIT,0o750,a.pw_gid)
        names=kit_file_names(KIT)
        for name in names:
            pilot.protected(KIT/name,0o600 if name.endswith(".json") else 0o640)
        retired=validate_kit_metadata(session.read_json(KIT/"certificate-kit.json"))
        read_client_record(KIT,runtime_seconds=retired.get("runtime_seconds",DEFAULT_RUNTIME))
        old=history_operation()
        os.rename(KIT,old/"retired-certificate-kit")
        durable_directory(old); durable_directory(KIT.parent)
    make_directory(KIT,0o750,a.pw_gid)
    created=int(time.time())
    try:
        runtime.cmd("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days",days,
                    "-subj","/CN=FamilyVPN restricted pilot CA",
                    "-addext","basicConstraints=critical,CA:TRUE",
                    "-addext","keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout",str(KIT/"ca.key"),"-out",str(KIT/"ca.crt"),timeout=30)
        runtime.cmd("openssl","req","-newkey","rsa:2048","-nodes",
                    "-subj","/CN="+pilot.CERT_NAME,"-keyout",str(KIT/"server.key"),
                    "-out",str(KIT/"server.csr"),timeout=30)
        pilot.write(KIT/"extensions","basicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:"+pilot.CERT_NAME+"\n",0o600)
        runtime.cmd("openssl","x509","-req","-in",str(KIT/"server.csr"),
                    "-CA",str(KIT/"ca.crt"),"-CAkey",str(KIT/"ca.key"),
                    "-set_serial",str(uuid.uuid4().int),"-days",days,
                    "-extfile",str(KIT/"extensions"),"-out",str(KIT/"server.crt"))
        for name in ("ca.key","server.csr","extensions"):
            (KIT/name).unlink()
        expiries=[]
        for name in ("ca.crt","server.crt","server.key"):
            os.chown(KIT/name,0,a.pw_gid); (KIT/name).chmod(0o640)
            fd=os.open(KIT/name,os.O_RDONLY|os.O_NOFOLLOW)
            try: os.fsync(fd)
            finally: os.close(fd)
            if name.endswith(".crt"):
                end=runtime.cmd("openssl","x509","-in",str(KIT/name),"-enddate","-noout").strip()
                need(end.startswith("notAfter="),"Missing certificate expiry")
                expiries.append(int(ssl.cert_time_to_seconds(end.split("=",1)[1])))
        metadata={"version":1,"created_unix":created,"expires_unix":min(expiries),
                  "validity_hours":validity_hours,"server_name":pilot.CERT_NAME}
        if duration==EXTENDED_RUNTIME:
            metadata.update(version=2,runtime_seconds=duration)
        write_json(KIT/"certificate-kit.json",metadata)
        meta=validate_kit(KIT,a.pw_gid,runtime_seconds=duration)
        durable_directory(KIT)
    except BaseException:
        os.chown(KIT,0,0); KIT.chmod(0o700)
        raise
    return meta


def require_inactive():
    values=runtime.properties(pilot.SERVICE,"ActiveState","MainPID","ControlPID")
    need(values=={"ActiveState":"inactive","MainPID":"0","ControlPID":"0"},
         "Pilot must be confirmed inactive")
    need(not (pilot.BASE/"admitted").exists() and not (pilot.BASE/"admitted").is_symlink(),
         "Stale admission marker")
    for args in (("ss","-H","-lnt","sport","=",":18444"),
                 ("ss","-H","-tn","state","established","sport","=",":18444")):
        need(not runtime.cmd(*args).strip(),"Pilot sockets remain")


def compare_firewall(admission,uid):
    access=admission.get("access_policy","single_ipv4")
    if access=="authenticated_public_ipv4":
        need("source" not in admission,"Roaming admission must not bind a phone source")
        addr,_,wan=pilot.validate_roaming_endpoints(admission["listen"],admission["lan"],admission["wan"])
        source=None
    else:
        need(access=="single_ipv4" and "access_policy" not in admission,"Invalid access policy")
        addr,_,wan,source=pilot.validate_endpoints(admission["listen"],admission["lan"],
                                                 admission["wan"],admission["source"])
    actual=json.loads(runtime.cmd("nft","-j","-s","list","table","inet",pilot.TABLE))
    options={"access_policy":access} if access=="authenticated_public_ipv4" else {}
    need(runtime.normalized_live_policy(actual)==runtime.expected_policy(addr,wan,source,uid,**options),
         "Effective firewall differs")


def inspect_existing(a):
    """Ownership/policy inspection deliberately allows expired retired TLS."""
    require_inactive(); safe_directory(pilot.BASE,0o750,a.pw_gid)
    admission=session.read_json(pilot.BASE/"admission.json")
    fields={"listen","lan","wan","source","port"}
    fresh_fields=fields|{"platform"}
    extended_fields=fresh_fields|{"runtime_seconds","runtime_dir"}
    roaming_fields=(extended_fields-{"source"})|{"access_policy"}
    need(isinstance(admission,dict) and set(admission) in (fields,fresh_fields,extended_fields,roaming_fields) and
         type(admission["port"]) is int and admission["port"]==pilot.PORT,"Unexpected retired admission")
    roaming=set(admission)==roaming_fields
    access={"access_policy":"authenticated_public_ipv4"} if roaming else {}
    if roaming:
        need(admission["access_policy"]=="authenticated_public_ipv4","Invalid retired access policy")
        addr,_,wan=pilot.validate_roaming_endpoints(admission["listen"],admission["lan"],admission["wan"])
        source=None
    else:
        addr,_,wan,source=pilot.validate_endpoints(admission["listen"],admission["lan"],
                                                 admission["wan"],admission["source"])
    fresh="platform" in admission
    extended=set(admission) in (extended_fields,roaming_fields)
    duration=trial_runtime(admission.get("runtime_seconds",DEFAULT_RUNTIME))
    need(not extended or duration==EXTENDED_RUNTIME,"Invalid retired duration")
    need(not fresh or admission["platform"] in ("android","ios"),"Unknown retired platform")
    version=4 if roaming else (3 if extended else (2 if fresh else 1))
    expected_marker=("familyvpn-pilot-prepared-v"+str(version)+"\n").encode()
    need(pilot.protected(pilot.BASE/"marker",0o600)==expected_marker,"Unexpected retired marker")
    required={"marker","admission.json","config.json","isolation.nft","ca.crt","server.crt","server.key",
              "device.json" if fresh else "owner-ios.json"}
    optional={"session.json","consumed","baseline.json"} if fresh else set()
    names={p.name for p in pilot.BASE.iterdir()}
    need(required<=names and names<=required|optional,"Unrecognized pilot files")
    session.inspect_consumed(pilot.BASE,admission)
    file_hashes={}
    for name in names:
        mode=0o640 if name in {"config.json","ca.crt","server.crt","server.key"} or (
            name=="consumed" and extended) else 0o600
        file_hashes[name]=(mode,hashlib.sha256(pilot.protected(pilot.BASE/name,mode)).hexdigest())
    rules,blocked=pilot.make_policy(addr,wan,source,a.pw_uid,**access)
    need(pilot.protected(pilot.BASE/"isolation.nft",0o600).decode()==rules,"Retired policy differs")
    options={"runtime_seconds":duration,"runtime_dir":admission["runtime_dir"]} if extended else {}
    firewall,service=pilot.render_units(blocked,**options)
    units={pilot.FIREWALL:firewall.encode(),pilot.SERVICE:service.encode()}
    if extended:
        units.update({name:text.encode() for name,text in
                      pilot.render_support_units(admission["runtime_dir"]).items()})
        require_guard_inactive()
    for name,data in units.items():
        need(pilot.protected(pilot.UNIT/name,0o644)==data,"Retired unit differs")
        values=runtime.properties(name,"FragmentPath","DropInPaths","NeedDaemonReload")
        need(values=={"FragmentPath":str(pilot.UNIT/name),"DropInPaths":"","NeedDaemonReload":"no"},
             "Unexpected effective unit")
    need(runtime.properties(pilot.FIREWALL,"ActiveState")=={"ActiveState":"active"},"Firewall must remain active")
    compare_firewall(admission,a.pw_uid)
    oldcfg=json.loads(pilot.protected(pilot.BASE/"config.json",0o640))
    stagecfg=json.loads(pilot.protected(stage.P/"config.json",0o640))
    ids=[bundle.canonical_uuid(c["id"]) for c in stagecfg["inbounds"][0]["settings"]["clients"]]
    ids.extend(bundle.canonical_uuid(c["id"]) for c in oldcfg["inbounds"][0]["settings"]["clients"])
    return {"admission":admission,"rules":rules,"units":units,"previous_ids":ids,
            "file_hashes":file_hashes,"baseline":runtime.capture_baseline()}


def require_guard_inactive():
    keys=("ActiveState","MainPID","ControlPID")
    raw=runtime.cmd("systemctl","show",pilot.GUARD,
                    *sum((["-p",key] for key in keys),[]),allowed=(0,1,4))
    lines=raw.splitlines()
    values={}
    for line in lines:
        key,sep,value=line.partition("=")
        need(sep and key in keys and key not in values,"Invalid guard properties")
        values[key]=value
    need(values=={"ActiveState":"inactive","MainPID":"0","ControlPID":"0"},
         "Pilot guard must be confirmed inactive")


def require_absent_unit(name):
    need(name==pilot.GUARD,"Unexpected new unit")
    path=pilot.UNIT/name
    need(not path.exists() and not path.is_symlink(),"New guard unit already exists")
    keys=("LoadState","FragmentPath","DropInPaths")
    raw=runtime.cmd("systemctl","show",name,*sum((["-p",key] for key in keys),[]),allowed=(0,1,4))
    values={}
    for line in raw.splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in keys and key not in values,"Invalid absent unit properties")
        values[key]=value
    need(values=={"LoadState":"not-found","FragmentPath":"","DropInPaths":""},
         "New guard unit is already provided by the system")


def install_absent_unit(path,data,created):
    temporary=path.with_name(path.name+".pilot-rotation-"+uuid.uuid4().hex)
    pilot.write(temporary,data,0o644)
    try:
        info=temporary.stat()
        os.link(temporary,path,follow_symlinks=False)
        created[path.name]=(info.st_dev,info.st_ino)
        durable_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def replace_file(path,data,mode):
    temporary=path.with_name(path.name+".pilot-rotation-"+uuid.uuid4().hex)
    pilot.write(temporary,data,mode)
    os.replace(temporary,path)
    durable_directory(path.parent)


def transaction(rules):
    need(rules.startswith("table inet "+pilot.TABLE+" {\n"),"Unexpected firewall transaction")
    return "delete table inet "+pilot.TABLE+"\n"+rules


def validate_candidate(candidate,unitdir,request,baseline):
    runtime.check_baseline_state(baseline)
    # Validate exactly the candidate while substituting only its temporary
    # certificate paths; do not validate against the retired certificate.
    cfg=json.loads(pilot.protected(candidate/"config.json",0o640))
    checked=copy.deepcopy(cfg)
    checked["inbounds"][0]["streamSettings"]["tlsSettings"]["certificates"]=[
        {"certificateFile":str(candidate/"server.crt"),"keyFile":str(candidate/"server.key")}]
    gid=candidate.stat().st_gid
    write_json(candidate/"validation.json",checked,0o640,gid)
    try:
        runtime.cmd("runuser","-u",pilot.USER,"--",stage.XRAY,"run","-test","-config",str(candidate/"validation.json"))
    finally: (candidate/"validation.json").unlink(missing_ok=True)
    policy=transaction(pilot.protected(candidate/"isolation.nft",0o600).decode())
    pilot.write(unitdir/"apply.nft",policy,0o600)
    runtime.cmd("nft","-c","-f",str(unitdir/"apply.nft"))
    runtime.cmd("systemd-analyze","verify",*(str(unitdir/name) for name in session.unit_names(candidate)))
    # Source remains independently observed operator input; route lookup does
    # not discover or authenticate the current phone source.
    observed=runtime.audit.parse_wan(runtime.cmd("curl","--noproxy","*","--interface","eth0","-4",
                                  "-fsS","--max-time","8","https://www.cloudflare.com/cdn-cgi/trace"))
    need(str(observed)==request["wan"],"Current WAN changed")
    access=request.get("access_policy","single_ipv4")
    if access=="authenticated_public_ipv4":
        runtime.check_return_route(request["listen"],None,access_policy=access)
    else:
        need(access=="single_ipv4","Unexpected candidate access policy")
        route=json.loads(runtime.cmd("ip","-j","-4","route","get",request["source"]))
        need(len(route)==1 and route[0].get("dev")=="eth0" and route[0].get("prefsrc")==request["listen"],
             "Unexpected return route")


def publish(candidate,operation,old,new_admission,uid,*,postcheck=None):
    """Closed transaction. Failure restores the old state without starting it."""
    previous=operation/"previous"; failed=operation/"failed-candidate"
    duration=trial_runtime(new_admission.get("runtime_seconds",DEFAULT_RUNTIME))
    unit_names=UNIT_NAMES+((pilot.GUARD,) if duration==EXTENDED_RUNTIME else ())
    added=set(unit_names)-set(old["units"])
    need(added<={pilot.GUARD},"Unexpected new managed unit")
    moved_old=False; moved_new=False; changed_units=False; applied=False
    created_units={}
    def closed():
        require_inactive()
        if pilot.GUARD in old["units"] or pilot.GUARD in created_units:
            require_guard_inactive()
    try:
        closed()
        runtime.check_baseline_state(old["baseline"])
        compare_firewall(old["admission"],uid)
        need({p.name for p in pilot.BASE.iterdir()}==set(old["file_hashes"]),"Pilot files changed during preparation")
        for name,(mode,digest) in old["file_hashes"].items():
            need(hashlib.sha256(pilot.protected(pilot.BASE/name,mode)).hexdigest()==digest,
                 "Pilot material changed during preparation")
        for name,data in old["units"].items():
            need(pilot.protected(pilot.UNIT/name,0o644)==data,"Unit changed during preparation")
        for name in added:require_absent_unit(name)
        os.rename(pilot.BASE,previous); moved_old=True
        durable_directory(operation); durable_directory(pilot.BASE.parent)
        os.rename(candidate,pilot.BASE); moved_new=True
        durable_directory(pilot.BASE.parent)
        changed_units=True
        for name in unit_names:
            data=pilot.protected(operation/name,0o644)
            if name in added:install_absent_unit(pilot.UNIT/name,data,created_units)
            else:replace_file(pilot.UNIT/name,data,0o644)
        for name in set(old["units"])-set(unit_names):
            (pilot.UNIT/name).unlink()
            durable_directory(pilot.UNIT)
        runtime.cmd("systemctl","daemon-reload")
        applied=True  # A timeout may occur after the kernel committed it.
        runtime.cmd("nft","-f",str(operation/"apply.nft"))
        compare_firewall(new_admission,uid)
        closed()
        runtime.check()
        if postcheck is not None:postcheck()
        write_json(operation/"result.json",{"version":1,"state":"installed-inactive"})
        durable_directory(operation)
    except BaseException:
        errors=[]
        try:closed()
        except BaseException:
            try:
                if pilot.GUARD in old["units"] or pilot.GUARD in created_units:
                    runtime.cmd("systemctl","stop",pilot.GUARD)
                runtime.stop()
                closed()
            except BaseException:errors.append("stop")
        if not errors:
            try:
                if moved_new:
                    os.rename(pilot.BASE,failed)
                elif candidate.exists():
                    os.rename(candidate,failed)
                if moved_old:os.rename(previous,pilot.BASE)
                durable_directory(pilot.BASE.parent);durable_directory(operation)
            except BaseException:errors.append("files")
            if changed_units:
                try:
                    for name,data in old["units"].items():replace_file(pilot.UNIT/name,data,0o644)
                    for name,identity in created_units.items():
                        target=pilot.UNIT/name
                        info=target.lstat()
                        need(stat.S_ISREG(info.st_mode) and (info.st_dev,info.st_ino)==identity,
                             "New managed unit changed during recovery")
                        target.unlink();durable_directory(pilot.UNIT)
                    runtime.cmd("systemctl","daemon-reload")
                except BaseException:errors.append("units")
            if applied:
                try:runtime.cmd("nft","-f",str(operation/"rollback.nft"))
                except BaseException:errors.append("firewall")
            try:
                closed();compare_firewall(old["admission"],uid)
                runtime.check_baseline_state(old["baseline"])
            except BaseException:errors.append("verification")
        if errors:
            raise RuntimeError("ROTATION_RECOVERY_UNCONFIRMED; keep both forwards closed") from None
        raise RuntimeError("ROTATION_ROLLED_BACK_INACTIVE; retired and candidate materials preserved") from None


def rotate(request,*,routers_closed=False):
    need(routers_closed,"Both forwards must be independently verified closed")
    request=validate_request(request);a=account()
    duration=trial_runtime(request.get("runtime_seconds",DEFAULT_RUNTIME))
    old=inspect_existing(a)
    meta=validate_kit(KIT,a.pw_gid,runtime_seconds=duration)
    read_client_record(KIT,request=request,runtime_seconds=duration)
    operation=history_operation()
    candidate=pilot.BASE.parent/(".familyvpn-pilot-next-"+uuid.uuid4().hex)
    os.rename(KIT,candidate)
    durable_directory(candidate.parent)
    try:
        (candidate/"certificate-kit.json").rename(operation/"certificate-kit.json")
        record=read_client_record(candidate,request=request,runtime_seconds=duration)
        ident=trial_identifier(record,old["previous_ids"])
        if record is not None:
            (candidate/CLIENT_RECORD).rename(operation/CLIENT_RECORD)
        options={"runtime_seconds":duration,"runtime_dir":str(Path(__file__).parent.resolve())} if (
            duration==EXTENDED_RUNTIME) else {}
        data=bundle.render(request["listen"],request["lan"],request["wan"],request["source"],
                           a.pw_uid,ident,pilot.protected(candidate/"ca.crt",0o640).decode(),
                           platform=request["platform"],previous_ids=old["previous_ids"],**options)
        marker="familyvpn-pilot-prepared-v3\n" if duration==EXTENDED_RUNTIME else "familyvpn-pilot-prepared-v2\n"
        for name,value,mode,gid in (
            ("marker",marker,0o600,0),
            ("admission.json",json.dumps(data["admission"]),0o600,0),
            ("config.json",json.dumps(data["config"]),0o640,a.pw_gid),
            ("device.json",json.dumps(data["profile"]),0o600,0),
            ("isolation.nft",data["isolation"],0o600,0),
            ("baseline.json",json.dumps(old["baseline"]),0o600,0)):
            pilot.write(candidate/name,value,mode,gid)
        new_units={pilot.SERVICE:data["service_unit"],pilot.FIREWALL:data["firewall_unit"]}
        new_units.update(data.get("support_units",{}))
        expected_names=UNIT_NAMES+((pilot.GUARD,) if duration==EXTENDED_RUNTIME else ())
        need(set(new_units)==set(expected_names),"Unexpected candidate units")
        for name,text in new_units.items():pilot.write(operation/name,text,0o644)
        for name,text in old["units"].items():pilot.write(operation/(name+".previous"),text,0o600)
        write_json(operation/"unit-state.json",{"version":1,"previous":sorted(old["units"]),"new":sorted(new_units)})
        pilot.write(operation/"rollback.nft",transaction(old["rules"]),0o600)
        validate_candidate(candidate,operation,request,old["baseline"])
        issued=int(time.time())
        if duration==EXTENDED_RUNTIME:
            need(meta["expires_unix"]-issued>=certificate_remaining(duration),
                 "Certificates no longer cover activation and trial duration")
        digest=session.fingerprint(candidate,operation)
        write_json(candidate/"session.json",session.create_record(digest,issued,runtime_seconds=duration))
        session.verify(candidate,operation,admission=True)
        durable_directory(candidate);durable_directory(operation)
    except BaseException:
        if candidate.exists():
            os.rename(candidate,operation/"uninstalled-candidate")
            durable_directory(operation);durable_directory(candidate.parent)
        raise
    publish(candidate,operation,old,data["admission"],a.pw_uid)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    cert=sub.add_parser("prepare-certificates")
    cert.add_argument("--retire-existing-kit",action="store_true")
    cert.add_argument("--runtime-seconds",type=int,choices=(DEFAULT_RUNTIME,EXTENDED_RUNTIME),default=DEFAULT_RUNTIME)
    client=sub.add_parser("prepare-client",help="Reserve a client identity without source or activation")
    client.add_argument("--platform",choices=("ios","android"),required=True)
    client.add_argument("--core-version",required=True)
    client.add_argument("--runtime-seconds",type=int,choices=(DEFAULT_RUNTIME,EXTENDED_RUNTIME),default=DEFAULT_RUNTIME)
    client.add_argument("--wan-file",type=Path,
                        help="Optional root-owned 0600 file with freshly verified public IPv4")
    rot=sub.add_parser("rotate")
    rot.add_argument("--request",type=Path,required=True)
    rot.add_argument("--routers-verified-closed",action="store_true")
    args=parser.parse_args()
    try:
        os.umask(0o077)
        with session.operation_lock():
            if args.mode=="prepare-certificates":
                meta=prepare_certificates(retire_existing=args.retire_existing_kit,runtime_seconds=args.runtime_seconds)
                print("PILOT_CERTIFICATE_KIT_READY; validity_hours="+str(meta["validity_hours"])+
                      "; runtime_seconds="+str(meta.get("runtime_seconds",DEFAULT_RUNTIME))+"; expires_utc="+
                      time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime(meta["expires_unix"])),flush=True)
                print("NO_TRIAL_AUTHORIZATION_OR_LISTENER_CREATED",flush=True)
            elif args.mode=="prepare-client":
                record=prepare_client(platform=args.platform,target_core=args.core_version,wan_file=args.wan_file,
                                      runtime_seconds=args.runtime_seconds)
                print("PILOT_CLIENT_CANDIDATE_RESERVED; platform="+record["platform"]+
                      "; target_core="+record["core_version"]+
                      "; runtime_seconds="+str(record.get("runtime_seconds",DEFAULT_RUNTIME)),flush=True)
                print("NO_SERVER_REGISTRATION_OR_ADMISSION_PERFORMED",flush=True)
            else:
                request=validate_request(session.read_json(args.request))
                rotate(request,routers_closed=args.routers_verified_closed)
                version="3" if request.get("runtime_seconds",DEFAULT_RUNTIME)==EXTENDED_RUNTIME else "2"
                print("PILOT_ROTATED_V"+version+"_INACTIVE; old_state_archived; admission_not_consumed",flush=True)
    except Exception as error:
        outcome=str(error)
        allowed={
            "ROTATION_RECOVERY_UNCONFIRMED; keep both forwards closed",
            "ROTATION_ROLLED_BACK_INACTIVE; retired and candidate materials preserved"}
        if outcome in allowed:raise SystemExit(outcome) from None
        raise SystemExit("PILOT_PREPARATION_FAILED; keep forwards closed; inspect protected state; no sensitive details printed") from None


if __name__=="__main__": main()
