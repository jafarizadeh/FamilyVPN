#!/usr/bin/env python3
"""Protected bounded trial authorization. No network or service operations.

The record binds a fresh candidate to a deadline. An exclusive, durable
consumed file blocks reuse even if the admission attempt fails. It is not
a substitute for the systemd runtime cap, router closure or operator guard.
"""
import hashlib
import json
import os
import re
import time

if __package__:
    from . import prepare_external_pilot as pilot
else:
    import prepare_external_pilot as pilot

MAX_LIFETIME=7200
MIN_ADMISSION_REMAINING=1260  # 20-minute service cap plus one minute of margin.
CONSUMED=b"familyvpn-trial-consumed-v1\n"
MATERIALS=(("marker",0o600),("admission.json",0o600),("config.json",0o640),
           ("device.json",0o600),("isolation.nft",0o600),("ca.crt",0o640),
           ("server.crt",0o640),("server.key",0o640))


def need(condition,message):
    if not condition:raise RuntimeError(message)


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


def fingerprint(root,units):
    h=hashlib.sha256()
    for path,mode,label in [(root/n,m,n) for n,m in MATERIALS]+[
            (units/pilot.SERVICE,0o644,"service-unit"),
            (units/pilot.FIREWALL,0o644,"firewall-unit")]:
        data=pilot.protected(path,mode)
        need(0<len(data)<=65536,"Invalid trial material size")
        h.update(label.encode("ascii")+b"\0"+len(data).to_bytes(8,"big")+data)
    return h.hexdigest()


def create_record(digest,now,*,lifetime=MAX_LIFETIME):
    need(type(now) is int and type(lifetime) is int and
         MIN_ADMISSION_REMAINING<=lifetime<=MAX_LIFETIME,"Invalid trial lifetime")
    need(isinstance(digest,str) and re.fullmatch(r"[a-f0-9]{64}",digest),"Invalid trial fingerprint")
    return {"version":1,"issued_unix":now,"expires_unix":now+lifetime,"fingerprint":digest}


def validate_record(record,digest,now,*,admission=False):
    need(isinstance(record,dict) and set(record)=={"version","issued_unix","expires_unix","fingerprint"},
         "Invalid trial authorization fields")
    v,i,e=record["version"],record["issued_unix"],record["expires_unix"]
    need(type(v) is int and v==1 and type(i) is int and type(e) is int and type(now) is int
         and 0<=i<=now<e and MIN_ADMISSION_REMAINING<=e-i<=MAX_LIFETIME,
         "Trial authorization expired or invalid")
    need(isinstance(digest,str) and re.fullmatch(r"[a-f0-9]{64}",digest)
         and record["fingerprint"]==digest,"Trial materials changed")
    if admission:need(e-now>=MIN_ADMISSION_REMAINING,"Insufficient trial time remaining")
    return e


def verify(root,units,*,admission=False,now=None):
    if now is None:now=int(time.time())
    expiry=validate_record(read_json(root/"session.json"),fingerprint(root,units),now,admission=admission)
    consumed=root/"consumed"
    present=consumed.exists() or consumed.is_symlink()
    if present:
        need(pilot.protected(consumed,0o600)==CONSUMED,"Invalid consumed record")
    if admission:need(not present,"Trial authorization already consumed")
    return expiry


def claim(root,units):
    verify(root,units,admission=True)
    # O_EXCL prevents concurrent or repeated admission. Never remove this
    # file, including on an exception; a new trial must use fresh materials.
    fd=os.open(root/"consumed",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        need(os.write(fd,CONSUMED)==len(CONSUMED),"Incomplete consumption record")
        os.fsync(fd)
    finally:
        os.close(fd)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
