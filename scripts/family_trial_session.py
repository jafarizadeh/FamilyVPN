#!/usr/bin/env python3
"""Protected bounded trial authorization and durable single-use run leases."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path

if __package__:
    from . import prepare_external_pilot as pilot
else:
    import prepare_external_pilot as pilot

MAX_LIFETIME=7200
MIN_ADMISSION_REMAINING=1260
EXTENDED_ADMISSION_MARGIN=60
CONSUMED=b"familyvpn-trial-consumed-v1\n"
MATERIALS=(("marker",0o600),("admission.json",0o600),("config.json",0o640),
           ("device.json",0o600),("isolation.nft",0o600),("ca.crt",0o640),
           ("server.crt",0o640),("server.key",0o640),("baseline.json",0o600))
LOCK=Path("/run/familyvpn-pilot-control/operation.lock")


class TrialExpired(RuntimeError):
    """The already authorized absolute run interval has ended."""


def need(condition,message):
    if not condition:raise RuntimeError(message)


@contextmanager
def operation_lock(*, exclusive=True):
    need(os.geteuid()==0,"Root required")
    LOCK.parent.mkdir(mode=0o700,exist_ok=True)
    parent=LOCK.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and
         stat.S_IMODE(parent.st_mode)==0o700,"Unsafe operation lock directory")
    fd=os.open(LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
             stat.S_IMODE(s.st_mode)==0o600,"Unsafe operation lock")
        fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def unique_pairs(items):
    result={}
    for k,v in items:
        need(k not in result,"Duplicate trial field")
        result[k]=v
    return result


def read_json(path):
    raw=pilot.protected(path,0o600)
    need(len(raw)<=65536,"Trial file too large")
    return json.loads(raw,object_pairs_hook=unique_pairs)


def unit_names(root):
    extended=pilot.protected(root/"marker",0o600) in (
        b"familyvpn-pilot-prepared-v3\n",b"familyvpn-pilot-prepared-v4\n")
    return (pilot.SERVICE,pilot.FIREWALL)+((pilot.GUARD,) if extended else ())


def fingerprint(root,units):
    h=hashlib.sha256()
    labels={pilot.SERVICE:"service-unit",pilot.FIREWALL:"firewall-unit",pilot.GUARD:"guard-unit"}
    paths=[(root/n,m,n) for n,m in MATERIALS]
    paths.extend((units/n,0o644,labels[n]) for n in unit_names(root))
    for path,mode,label in paths:
        data=pilot.protected(path,mode)
        need(0<len(data)<=65536,"Invalid trial material size")
        h.update(label.encode("ascii")+b"\0"+len(data).to_bytes(8,"big")+data)
    return h.hexdigest()


def create_record(digest,now,*,lifetime=MAX_LIFETIME,runtime_seconds=1200):
    duration=pilot.validate_runtime_seconds(runtime_seconds)
    need(type(now) is int and now>=0 and type(lifetime) is int and
         MIN_ADMISSION_REMAINING<=lifetime<=MAX_LIFETIME,"Invalid trial lifetime")
    need(isinstance(digest,str) and re.fullmatch(r"[a-f0-9]{64}",digest),"Invalid trial fingerprint")
    if duration==pilot.DEFAULT_RUNTIME_SECONDS:
        return {"version":1,"issued_unix":now,"expires_unix":now+lifetime,"fingerprint":digest}
    return {"version":2,"issued_unix":now,"admit_before_unix":now+lifetime,
            "runtime_seconds":duration,"fingerprint":digest}


def validate_run_claim(claim,record=None,*,now=None):
    need(isinstance(claim,dict) and set(claim)=={
         "version","started_unix","ends_unix","runtime_seconds","fingerprint"},"Invalid run lease fields")
    v,s,e,d=claim["version"],claim["started_unix"],claim["ends_unix"],claim["runtime_seconds"]
    need(type(v) is int and v==2 and type(s) is int and type(e) is int and
         type(d) is int and d==pilot.EXTENDED_RUNTIME_SECONDS and 0<=s<e and e-s==d,
         "Invalid run lease interval")
    need(isinstance(claim["fingerprint"],str) and
         re.fullmatch(r"[a-f0-9]{64}",claim["fingerprint"]),"Invalid run lease fingerprint")
    if record is not None:
        need(claim["fingerprint"]==record["fingerprint"] and d==record["runtime_seconds"] and
             record["issued_unix"]<=s<record["admit_before_unix"],"Run lease differs from authorization")
    if now is not None:
        need(type(now) is int and now>=s,"Run clock moved before admission")
        if now>=e:raise TrialExpired("Trial run interval expired")
    return e


def validate_record(record,digest,now,*,admission=False,consumption=None):
    need(isinstance(record,dict),"Invalid trial authorization fields")
    version=record.get("version")
    need(type(version) is int and version in (1,2),"Invalid trial authorization version")
    need(type(now) is int and isinstance(digest,str) and re.fullmatch(r"[a-f0-9]{64}",digest)
         and record.get("fingerprint")==digest,"Trial materials changed")
    if version==1:
        need(set(record)=={"version","issued_unix","expires_unix","fingerprint"},
             "Invalid trial authorization fields")
        i,e=record["issued_unix"],record["expires_unix"]
        need(type(i) is int and type(e) is int and 0<=i<=now<e and
             MIN_ADMISSION_REMAINING<=e-i<=MAX_LIFETIME,"Trial authorization expired or invalid")
        if admission:need(e-now>=MIN_ADMISSION_REMAINING,"Insufficient trial time remaining")
        return e
    need(set(record)=={"version","issued_unix","admit_before_unix","runtime_seconds","fingerprint"},
         "Invalid trial authorization fields")
    i,a,d=record["issued_unix"],record["admit_before_unix"],record["runtime_seconds"]
    need(type(i) is int and type(a) is int and 0<=i<=now and
         MIN_ADMISSION_REMAINING<=a-i<=MAX_LIFETIME and type(d) is int and
         d==pilot.EXTENDED_RUNTIME_SECONDS,"Invalid extended authorization")
    if consumption is not None:
        need(not admission,"Trial authorization already consumed")
        return validate_run_claim(consumption,record,now=now)
    need(now<a,"Trial admission deadline passed")
    if admission:need(a-now>=EXTENDED_ADMISSION_MARGIN,"Insufficient admission time remaining")
    return a


def read_run_claim(root):
    path=root/"consumed"
    raw=pilot.protected(path,0o640)
    need(path.stat().st_gid==root.stat().st_gid,"Unexpected run lease group")
    need(len(raw)<=4096,"Run lease too large")
    value=json.loads(raw,object_pairs_hook=unique_pairs)
    validate_run_claim(value)
    return value


def inspect_consumed(root,admission):
    """Retirement inspection: structure/binding checked even after expiry."""
    path=root/"consumed"
    if not (path.exists() or path.is_symlink()):return None
    if admission.get("runtime_seconds",1200)==pilot.DEFAULT_RUNTIME_SECONDS:
        need(pilot.protected(path,0o600)==CONSUMED,"Invalid consumed record")
        return None
    claim=read_run_claim(root)
    record=read_json(root/"session.json")
    validate_record(record,record.get("fingerprint"),claim["started_unix"],consumption=claim)
    return claim


def verify(root,units,*,admission=False,now=None):
    if now is None:now=int(time.time())
    record=read_json(root/"session.json")
    consumed=root/"consumed"
    present=consumed.exists() or consumed.is_symlink()
    claim=None
    if record.get("version")==2:
        a=read_json(root/"admission.json")
        need(a.get("runtime_seconds")==pilot.EXTENDED_RUNTIME_SECONDS,"Run duration differs")
        if present:claim=read_run_claim(root)
    elif present:
        need(pilot.protected(consumed,0o600)==CONSUMED,"Invalid consumed record")
    if admission:need(not present,"Trial authorization already consumed")
    return validate_record(record,fingerprint(root,units),now,admission=admission,consumption=claim)


def remaining_runtime(root,*,now=None):
    if now is None:now=int(time.time())
    record=read_json(root/"session.json")
    need(record.get("version")==2,"Extended trial required")
    path=root/"consumed"
    if path.exists() or path.is_symlink():
        return validate_run_claim(read_run_claim(root),record,now=now)-now
    return record["runtime_seconds"]


def claim(root,units):
    verify(root,units,admission=True)
    record=read_json(root/"session.json")
    extended=record["version"]==2
    mode=0o640 if extended else 0o600
    payload=CONSUMED
    if extended:
        now=int(time.time())
        validate_record(record,fingerprint(root,units),now,admission=True)
        claim={"version":2,"started_unix":now,"ends_unix":now+record["runtime_seconds"],
               "runtime_seconds":record["runtime_seconds"],"fingerprint":record["fingerprint"]}
        validate_run_claim(claim,record,now=now)
        payload=(json.dumps(claim,sort_keys=True,separators=(",",":"))+"\n").encode()
    fd=os.open(root/"consumed",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        if extended:
            os.fchown(fd,0,root.stat().st_gid)
            os.fchmod(fd,mode)
        need(os.write(fd,payload)==len(payload),"Incomplete consumption record")
        os.fsync(fd)
    finally:
        os.close(fd)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
