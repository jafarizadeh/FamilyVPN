#!/usr/bin/env python3
"""Enroll and revoke the two owner-phone *private lab* profiles on the dedicated Pi.

Root-only operator task. No public listener or router changes. No credentials
are printed. Changes require restarting the private stage. The existing test
credential is preserved. The protected registry is not an unattended API.
"""
import argparse
import copy
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
import uuid

if __package__:
    from .private_stage import P, SERVICE, stage_account, stop_confirmed, validate_network
    from .check_private_stage import audit
    from .mobile_client_profile import render, validate_profile
    from .stage_revocation_lab import accepted, atomic_config, ready, require, run
else:
    from private_stage import P, SERVICE, stage_account, stop_confirmed, validate_network
    from check_private_stage import audit
    from mobile_client_profile import render, validate_profile
    from stage_revocation_lab import accepted, atomic_config, ready, require, run

ROOT = Path("/var/lib/familyvpn-mobile-lab")
LABELS = {"owner-android": "android", "owner-ios": "ios"}
LOCK = ROOT / "operator.lock"
REGISTRY = ROOT / "registry.json"


def canonical_id(value):
    try:
        ident = uuid.UUID(value)
        if str(ident) == value and ident.version == 4:
            return value
    except (ValueError, AttributeError, TypeError):
        pass
    raise ValueError("Invalid client identifier")


def client_ids(config):
    try:
        inbounds = config["inbounds"]
        clients = inbounds[0]["settings"]["clients"]
        if len(inbounds) != 1 or inbounds[0]["protocol"] != "vless" or not isinstance(clients, list):
            raise ValueError
        if any(not isinstance(c, dict) or set(c) != {"id"} for c in clients):
            raise ValueError
        ids = [canonical_id(c["id"]) for c in clients]
        if len(set(ids)) != len(ids):
            raise ValueError
        return ids
    except (KeyError, TypeError, IndexError, ValueError):
        raise ValueError("Unexpected private-stage client schema") from None


def validate_registry(registry, config, owner_id):
    if not isinstance(registry, dict) or not set(registry) <= set(LABELS):
        raise ValueError("Unexpected mobile registry")
    values = [canonical_id(v) for v in registry.values()]
    if owner_id in values or len(set(values)) != len(values):
        raise ValueError("Registry credential collision")
    if set(client_ids(config)) != {canonical_id(owner_id), *values}:
        raise ValueError("Registry and server client list differ")


def plan(config, registry, owner_id, operation, label, new_id=None):
    validate_registry(registry, config, owner_id)
    if label not in LABELS:
        raise ValueError("Unknown lab device")
    updated = dict(registry)
    if operation == "enroll":
        if label in updated:
            raise ValueError("Device already enrolled")
        new_id = canonical_id(new_id)
        if new_id in client_ids(config):
            raise ValueError("Client identifier collision")
        updated[label] = new_id
    elif operation == "revoke":
        if label not in updated or new_id is not None:
            raise ValueError("Device not enrolled")
        del updated[label]
    else:
        raise ValueError("Unknown operation")
    result = copy.deepcopy(config)
    result["inbounds"][0]["settings"]["clients"] = [{"id": owner_id}] + [
        {"id": updated[n]} for n in sorted(updated)]
    validate_registry(updated, result, owner_id)
    return result, updated


def protected(path, mode):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and
            stat.S_IMODE(st.st_mode) == mode and st.st_nlink == 1,
            "Unexpected protected file metadata")
    return st


def json_bytes(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def atomic_private(path, data):
    fd, tmp = tempfile.mkstemp(prefix=".mobile-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def snapshot(path):
    if path.exists() or path.is_symlink():
        protected(path, 0o600)
        return path.read_bytes()
    return None


def restore(path, data):
    if data is None:
        path.unlink(missing_ok=True)
    else:
        atomic_private(path, data)


def transaction(operation, label):
    account = stage_account()
    marker = P / "deployment.marker"
    require(not P.is_symlink() and protected(marker, 0o600) and
            marker.read_text() == "familyvpn-stage-v1\n", "Unexpected stage marker")
    require(not ROOT.is_symlink(), "Unexpected registry path")
    ROOT.mkdir(mode=0o700, exist_ok=True)
    st = ROOT.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and
            stat.S_IMODE(st.st_mode) == 0o700, "Unsafe registry directory")
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        protected(LOCK, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        config_path = P / "config.json"
        metadata = protected(config_path, 0o640)
        require(metadata.st_gid == account.pw_gid, "Stage config group mismatch")
        original = config_path.read_bytes()
        config = json.loads(original)
        protected(P / "owner-test.json", 0o600)
        owner = json.loads((P / "owner-test.json").read_text())
        protected(P / "ca.crt", 0o640)
        ca = (P / "ca.crt").read_text()
        validate_profile(owner, ca)
        # Derive the actual LAN from the dedicated Ethernet address, not a guess.
        ip = json.loads(run(["ip", "-j", "-4", "addr", "show", "dev", "eth0"]).stdout)
        matches = [a for i in ip for a in i.get("addr_info", [])
                   if a.get("local") == owner["address"]]
        require(len(matches) == 1, "Stage Ethernet address not confirmed")
        import ipaddress
        lan = str(ipaddress.IPv4Interface(f'{owner["address"]}/{matches[0]["prefixlen"]}').network)
        addr, lan = validate_network(owner["address"], lan, "eth0")
        audit(addr, lan)
        run(["openssl", "x509", "-in", str(P/"server.crt"), "-checkend", "86400", "-noout"])
        registry_before = snapshot(REGISTRY)
        registry = json.loads(registry_before) if registry_before else {}
        validate_registry(registry, config, owner["id"])
        path = ROOT / (label + ".json")
        profile_before = snapshot(path)
        require((label in registry) == (profile_before is not None), "Profile registry mismatch")
        new_id = str(uuid.uuid4()) if operation == "enroll" else None
        target_config, target_registry = plan(config, registry, owner["id"], operation, label, new_id)
        new_profile = None
        if new_id:
            new_profile = render(dict(owner, id=new_id), ca, mode=LABELS[label])
        # Root-only recovery copy retained independently of transaction files.
        backup = ROOT / "recovery"
        backup.mkdir(mode=0o700, exist_ok=True)
        bst = backup.lstat()
        require(stat.S_ISDIR(bst.st_mode) and bst.st_uid == 0 and
                stat.S_IMODE(bst.st_mode) == 0o700, "Unsafe recovery directory")
        fd, name = tempfile.mkstemp(prefix="pre-change-", suffix=".json", dir=backup)
        with os.fdopen(fd, "wb") as f:
            f.write(original); f.flush(); os.fsync(f.fileno())
        with tempfile.TemporaryDirectory(prefix="familyvpn-enroll-probe-") as tmp:
            probe = Path(tmp)
            require(accepted(probe, owner, owner["id"]), "Existing client baseline failed")
            changed = False
            try:
                changed = True
                atomic_config(config_path, json_bytes(target_config), metadata)
                run(["systemctl", "restart", SERVICE], timeout=100)
                ready(owner["address"], owner["port"])
                require(accepted(probe, owner, owner["id"]), "Existing client unavailable")
                for ident in target_registry.values():
                    require(accepted(probe, owner, ident), "Enrolled client not usable")
                if operation == "revoke":
                    require(not accepted(probe, owner, registry[label]), "Revoked credential still usable")
                    require(accepted(probe, owner, owner["id"]), "Negative probe positive control failed")
                audit(addr, lan)
                if new_profile is not None:
                    atomic_private(path, json_bytes(new_profile))
                else:
                    path.unlink()
                atomic_private(REGISTRY, json_bytes(target_registry))
                print("PRIVATE_PHONE_" + operation.upper() + ": PASS", label, flush=True)
            except BaseException:
                try:
                    if changed:
                        atomic_config(config_path, original, metadata)
                        run(["systemctl", "restart", SERVICE], timeout=100)
                        ready(owner["address"], owner["port"])
                        require(accepted(probe, owner, owner["id"]), "Restored client unavailable")
                        for ident in registry.values():
                            require(accepted(probe, owner, ident), "Restored device unavailable")
                    restore(path, profile_before)
                    restore(REGISTRY, registry_before)
                    print("PRIVATE_PHONE_ROLLBACK: PASS", flush=True)
                except BaseException:
                    try:
                        stop_confirmed(SERVICE)
                    except Exception:
                        pass
                    print("PRIVATE_PHONE_ROLLBACK: INCOMPLETE; inspect protected recovery", flush=True)
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("enroll", "revoke"))
    parser.add_argument("label", choices=tuple(LABELS))
    a = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Root required on dedicated private test Pi")
    os.umask(0o077)
    try:
        transaction(a.operation, a.label)
    except Exception:
        raise SystemExit("PRIVATE_PHONE_OPERATION_FAILED; no sensitive details printed") from None


if __name__ == "__main__":
    main()
