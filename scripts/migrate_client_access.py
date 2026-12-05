#!/usr/bin/env python3
"""Continue one consumed seven-day lease with authenticated roaming IPv4.

The operator closes both forwards and finishes the old main and guard first.
No router action, admission, identity generation, certificate issuance, service
start, enablement or lease renewal is performed here. The old state is archived
whole; publication and rollback run under the existing exclusive operation lock.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import time
import uuid

if __package__:
    from . import rotate_external_pilot as rotation
else:
    import rotate_external_pilot as rotation

runtime=rotation.runtime
pilot=rotation.pilot
session=rotation.session
bundle=rotation.bundle
PRESERVED={"config.json","device.json","ca.crt","server.crt","server.key","baseline.json"}
CHANGED={"marker","admission.json","isolation.nft"}
V3=b"familyvpn-pilot-prepared-v3\n"
V4=b"familyvpn-pilot-prepared-v4\n"
ACCESS="authenticated_public_ipv4"


def need(value,message):
    if not value:raise RuntimeError(message)


def decode(raw):
    need(isinstance(raw,bytes) and 0<len(raw)<=65536,"Invalid migration document")
    return json.loads(raw,object_pairs_hook=session.unique_pairs)


def rebind_fingerprint(raw,expected,digest):
    """Change exactly one fingerprint token; preserve every other byte."""
    need(decode(raw)==expected,"Lease document changed before rebind")
    old=expected.get("fingerprint")
    need(isinstance(old,str) and re.fullmatch(r"[0-9a-f]{64}",old) and
         isinstance(digest,str) and re.fullmatch(r"[0-9a-f]{64}",digest),"Invalid migration fingerprint")
    pattern=rb'("fingerprint"\s*:\s*")'+old.encode()+rb'(")'
    rebound,count=re.subn(pattern,lambda match:match[1]+digest.encode()+match[2],raw)
    need(count==1 and decode(rebound)==dict(expected,fingerprint=digest),"Unsafe lease fingerprint rebind")
    return rebound


def inspect_lease(account):
    """Require a currently valid, already-consumed canonical v3/v4 trial."""
    rotation.require_inactive();rotation.require_guard_inactive()
    marker=pilot.protected(pilot.BASE/"marker",0o600)
    need(marker in (V3,V4),"Only an existing extended lease may migrate")
    # The current renderer retains the exact legacy v3 contract. This checks
    # its complete config/profile, certificates, units, firewall and lease.
    runtime.check()
    old=rotation.inspect_existing(account)
    admission=old["admission"]
    need(admission.get("runtime_seconds")==604800,"Migration cannot change trial duration")
    need(set(name for name,_ in session.MATERIALS)==PRESERVED|CHANGED,"Unsupported material contract")
    expected_names=PRESERVED|CHANGED|{"session.json","consumed"}
    need(set(old["file_hashes"])==expected_names,"A consumed complete lease is required")
    raw={}
    for name,(mode,digest) in old["file_hashes"].items():
        value=pilot.protected(pilot.BASE/name,mode)
        need(hashlib.sha256(value).hexdigest()==digest,"Pilot changed during migration inspection")
        raw[name]=value
    need(raw["marker"]==marker,"Pilot version changed during inspection")
    record=decode(raw["session.json"]);claim=decode(raw["consumed"])
    need(record.get("version")==2 and claim.get("version")==2,"An admitted extended lease is required")
    digest=session.fingerprint(pilot.BASE,pilot.UNIT)
    session.validate_record(record,digest,int(time.time()),consumption=claim)
    session.verify(pilot.BASE,pilot.UNIT)
    return old,raw,record,claim


def render_continuation(old,raw,runtime_dir,uid):
    admission=old["admission"]
    config=decode(raw["config.json"])
    identifier=bundle.canonical_uuid(config["inbounds"][0]["settings"]["clients"][0]["id"])
    # inspect_existing lists stage identities first, then the current canonical
    # single-client identity. Keep stage exclusions and explicitly continue this
    # one old identity; never weaken the fresh renderer's UUID exclusion guard.
    previous=old["previous_ids"]
    need(isinstance(previous,list) and previous and previous[-1]==identifier and
         previous.count(identifier)==1,"Existing identity is not independently bound")
    data=bundle.render(admission["listen"],admission["lan"],admission["wan"],None,uid,
                       identifier,raw["ca.crt"].decode(),platform=admission["platform"],
                       previous_ids=previous[:-1],runtime_seconds=604800,runtime_dir=runtime_dir,
                       access_policy=ACCESS)
    expected={name:admission[name] for name in ("listen","lan","wan","port","platform","runtime_seconds")}
    expected.update(runtime_dir=runtime_dir,access_policy=ACCESS)
    need(data["admission"]==expected,"Unexpected continuation admission")
    need(data["config"]==config and data["profile"]==decode(raw["device.json"]),
         "Roaming migration must preserve server configuration and phone profile")
    return data


def verify_published(expected):
    need({p.name for p in pilot.BASE.iterdir()}==set(expected),"Published migration inventory differs")
    modes=dict(session.MATERIALS,**{"session.json":0o600,"consumed":0o640})
    for name,value in expected.items():
        need(pilot.protected(pilot.BASE/name,modes[name])==value,"Published continuation bytes differ")
    rotation.require_inactive();rotation.require_guard_inactive()
    session.verify(pilot.BASE,pilot.UNIT)


def migrate(*,authenticated_roaming=False,routers_closed=False):
    need(authenticated_roaming,"Explicit authenticated roaming authorization is required")
    need(routers_closed,"Both forwards must be independently verified closed")
    account=rotation.account()
    runtime_dir=pilot.validate_runtime_dir(str(Path(__file__).resolve().parent))
    runtime.trusted_runtime_directory(runtime_dir)
    old,raw,record,claim=inspect_lease(account)
    if raw["marker"]==V4:
        need(old["admission"].get("access_policy")==ACCESS and
             old["admission"].get("runtime_dir")==runtime_dir,"A different migrated contract already exists")
        return "already-migrated"
    need(raw["marker"]==V3 and "access_policy" not in old["admission"],"Only fixed-source v3 can migrate")
    data=render_continuation(old,raw,runtime_dir,account.pw_uid)
    operation=rotation.history_operation()
    candidate=pilot.BASE.parent/(".familyvpn-pilot-migrate-"+uuid.uuid4().hex)
    rotation.make_directory(candidate,0o750,account.pw_gid)
    try:
        expected={name:raw[name] for name in PRESERVED}
        expected.update({"marker":V4,"admission.json":(json.dumps(data["admission"],sort_keys=True,indent=2)+"\n").encode(),
                         "isolation.nft":data["isolation"].encode()})
        for name,mode in session.MATERIALS:
            pilot.write(candidate/name,expected[name],mode,account.pw_gid if mode==0o640 else 0)
        units={pilot.SERVICE:data["service_unit"],pilot.FIREWALL:data["firewall_unit"]}
        units.update(data.get("support_units",{}))
        need(set(units)=={pilot.SERVICE,pilot.FIREWALL,pilot.GUARD},"Incomplete migration units")
        for name,value in units.items():pilot.write(operation/name,value,0o644)
        for name,value in old["units"].items():pilot.write(operation/(name+".previous"),value,0o600)
        pilot.write(operation/"rollback.nft",rotation.transaction(old["rules"]),0o600)
        rotation.validate_candidate(candidate,operation,data["admission"],old["baseline"])
        digest=session.fingerprint(candidate,operation)
        need(digest!=record["fingerprint"],"Migration did not change the protected contract")
        expected["session.json"]=rebind_fingerprint(raw["session.json"],record,digest)
        expected["consumed"]=rebind_fingerprint(raw["consumed"],claim,digest)
        pilot.write(candidate/"session.json",expected["session.json"],0o600)
        pilot.write(candidate/"consumed",expected["consumed"],0o640,account.pw_gid)
        # Never pass admission=True, create a record, or claim a second lease.
        session.verify(candidate,operation)
        rotation.write_json(operation/"migration.json",{
            "version":1,"operation":"authenticated-roaming-public-ipv4",
            "old_fingerprint":record["fingerprint"],"new_fingerprint":digest,
            "started_unix":claim["started_unix"],"ends_unix":claim["ends_unix"],
            "preserved_sha256":{name:hashlib.sha256(raw[name]).hexdigest() for name in sorted(PRESERVED)}})
        rotation.durable_directory(candidate);rotation.durable_directory(operation)
    except BaseException:
        if candidate.exists():
            candidate.rename(operation/"uninstalled-candidate")
            rotation.durable_directory(operation);rotation.durable_directory(candidate.parent)
        raise
    rotation.publish(candidate,operation,old,data["admission"],account.pw_uid,
                     postcheck=lambda:verify_published(expected))
    return "migrated"


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authenticated-roaming-public-ipv4",action="store_true")
    parser.add_argument("--routers-verified-closed",action="store_true")
    args=parser.parse_args(argv)
    try:
        import os
        os.umask(0o077)
        with session.operation_lock():
            outcome=migrate(authenticated_roaming=args.authenticated_roaming_public_ipv4,
                            routers_closed=args.routers_verified_closed)
        print("PILOT_ACCESS_ALREADY_MIGRATED_LEASE_PRESERVED_INACTIVE" if outcome=="already-migrated" else
              "PILOT_ACCESS_MIGRATED_LEASE_PRESERVED_INACTIVE",flush=True)
        return 0
    except Exception as error:
        message=str(error)
        if message in {"ROTATION_RECOVERY_UNCONFIRMED; keep both forwards closed",
                       "ROTATION_ROLLED_BACK_INACTIVE; retired and candidate materials preserved"}:
            raise SystemExit(message) from None
        raise SystemExit("PILOT_ACCESS_MIGRATION_FAILED; keep forwards closed; inspect protected state; no sensitive details printed") from None


if __name__=="__main__":raise SystemExit(main())
