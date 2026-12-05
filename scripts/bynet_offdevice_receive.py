"""Candidate ciphertext transfer acceptance and seven-generation retention.

Sender receipt MUST arrive over an independently authenticated SSH connection.
This verifies transport hashes, not plaintext recovery, signature or freshness
against a malicious sender. No production paths, network or automatic timer.
"""
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from scripts import bynet_backup as backup
from scripts import bynet_backup_envelope as envelope

NAMES = tuple(name + ".gpg" for name in envelope.FILES)
RECEIPT = "transfer.json"
KEEP = 7
MAX_RECEIPT = 4096
MAX_GENERATIONS = KEEP + 1
STAGE = re.compile(r"\.transfer-stage-[0-9a-f]{32}\Z")
RETIRED = re.compile(r"\.transfer-retired-" + backup.GENERATION.pattern + r"\Z")


def generation_name(name):
    backup.check(backup.GENERATION.fullmatch(name) is not None)
    return dt.datetime.strptime(name.split("-")[0], "%Y%m%dT%H%M%S%fZ").replace(tzinfo=dt.timezone.utc)


def bound(name):
    backup.check(name in NAMES)
    return (4096 if name == "manifest.json.gpg" else backup.MAX_BYTES) + 65536


def read_private(path, maximum, deadline, *, copy_to=None):
    backup.deadline_check(deadline)
    with contextlib.ExitStack() as stack:
        src = backup.open_safe(path, os.O_RDONLY | os.O_NONBLOCK)
        stack.callback(os.close, src)
        info = backup.regular(src, maximum)
        backup.check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
                     and info.st_size > 0)
        dst = None
        if copy_to is not None:
            dst = backup.open_safe(copy_to, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            stack.callback(os.close, dst)
        digest = hashlib.sha256()
        total = 0
        data = bytearray() if path.name == RECEIPT else None
        while True:
            backup.deadline_check(deadline)
            block = os.read(src, 65536)
            if not block:
                break
            total += len(block)
            backup.check(total <= maximum)
            digest.update(block)
            if data is not None:
                data.extend(block)
            if dst is not None:
                view = memoryview(block)
                while view:
                    n = os.write(dst, view)
                    backup.check(n > 0)
                    view = view[n:]
        backup.check(total == info.st_size)
        if dst is not None:
            os.fsync(dst)
        return bytes(data) if data is not None else {"size": total, "sha256": digest.hexdigest()}


def exact_entries(path, names):
    fd = backup.private_dir(path)
    try:
        backup.check(set(os.listdir(fd)) == set(names))
    finally:
        os.close(fd)


def receipt_for(ciphertexts, *, deadline):
    """Sender-side digest of a completed, private ciphertext generation."""
    ciphertexts = Path(ciphertexts)
    generation_name(ciphertexts.name)
    exact_entries(ciphertexts, NAMES)
    return {"version": 1, "generation": ciphertexts.name,
            "files": {name: read_private(ciphertexts / name, bound(name), deadline)
                      for name in NAMES}}


def parse_receipt(raw, name):
    def pairs(items):
        result = {}
        for k, v in items:
            backup.check(k not in result)
            result[k] = v
        return result
    try:
        result = json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, UnicodeError):
        raise backup.BackupError("transfer receipt rejected") from None
    backup.check(type(result) is dict and set(result) == {"version", "generation", "files"}
                 and type(result["version"]) is int and result["version"] == 1
                 and result["generation"] == name and type(result["files"]) is dict
                 and set(result["files"]) == set(NAMES))
    for filename, meta in result["files"].items():
        backup.check(type(meta) is dict and set(meta) == {"size", "sha256"}
                     and type(meta["size"]) is int and 0 < meta["size"] <= bound(filename)
                     and type(meta["sha256"]) is str
                     and re.fullmatch(r"[a-f0-9]{64}", meta["sha256"]) is not None)
    return result


def write_receipt(path, receipt):
    raw = (json.dumps(receipt, sort_keys=True) + "\n").encode()
    backup.check(len(raw) <= MAX_RECEIPT)
    fd = backup.open_safe(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def verify_bundle(bundle, *, deadline, name=None):
    name = bundle.name if name is None else name
    generation_name(name)
    exact_entries(bundle, (RECEIPT, name))
    receipt = parse_receipt(read_private(bundle / RECEIPT, MAX_RECEIPT, deadline), name)
    backup.check(receipt_for(bundle / name, deadline=deadline) == receipt)
    return receipt


def remove_verified_bundle(bundle, name, deadline):
    verify_bundle(bundle, deadline=deadline, name=name)
    for filename in NAMES:
        (bundle / name / filename).unlink()
    (bundle / name).rmdir()
    (bundle / RECEIPT).unlink()
    bundle.rmdir()


def publish(incoming, destination, *, now=None, seconds=180):
    """Publish a verified transfer, then keep the newest seven generations.

    incoming/<generation> contains transfer.json and a nested directory named
    <generation> with exactly three GPG files. The destination uses the same
    format so the inner directory works with the recovery verifier unchanged.
    Retention is transport-verified only; preserve a separate recovery copy.
    Unknown or corrupt contents stop the operation without broad deletion.
    """
    incoming, destination = map(Path, (incoming, destination))
    name = incoming.name
    stamp = generation_name(name)
    now = dt.datetime.now(dt.timezone.utc) if now is None else now
    backup.check(now.tzinfo is not None and stamp <= now + dt.timedelta(minutes=5))
    backup.check(all(p.is_absolute() and ".." not in p.parts for p in (incoming, destination)))
    backup.check(not incoming.is_relative_to(destination) and not destination.is_relative_to(incoming))
    deadline = time.monotonic() + seconds
    source = verify_bundle(incoming, deadline=deadline)
    with envelope.locked_directory(destination, ".receive.lock", create=True):
        entries = [p for p in destination.iterdir() if p.name != ".receive.lock"]
        backup.check(len(entries) <= MAX_GENERATIONS)
        existing = {}
        for path in entries:
            generation_name(path.name)
            existing[path.name] = verify_bundle(path, deadline=deadline)
        final = destination / name
        if name in existing:
            backup.check(existing[name] == source)
            return {"published": False, "generations": len(existing)}
        backup.check(len(existing) <= KEEP and (not existing or name > max(existing)))
        stage = destination / (".transfer-stage-" + uuid.uuid4().hex)
        stage.mkdir(mode=0o700)
        try:
            inner = stage / name
            inner.mkdir(mode=0o700)
            for filename in NAMES:
                meta = read_private(incoming / name / filename, bound(filename), deadline,
                                    copy_to=inner / filename)
                backup.check(meta == source["files"][filename])
            write_receipt(stage / RECEIPT, source)
            backup.check(verify_bundle(stage, deadline=deadline, name=name) == source)
            envelope.sync_directory(inner)
            envelope.sync_directory(stage)
            backup.check(not os.path.lexists(final))
            os.rename(stage, final)
            envelope.sync_directory(destination)
        finally:
            # Only fixed files created by this invocation; no recursive removal.
            if stage.exists():
                inner = stage / name
                if inner.exists():
                    for filename in NAMES:
                        path = inner / filename
                        if path.exists():
                            path.unlink()
                    inner.rmdir()
                receipt_path = stage / RECEIPT
                if receipt_path.exists():
                    receipt_path.unlink()
                stage.rmdir()
        verify_bundle(final, deadline=deadline)
        retained = sorted([*existing, name])
        for old in retained[:-KEEP]:
            path = destination / old
            verify_bundle(path, deadline=deadline)
            retired = destination / (".transfer-retired-" + old)
            backup.check(not os.path.lexists(retired))
            os.rename(path, retired)
            envelope.sync_directory(destination)
            remove_verified_bundle(retired, old, deadline)
            envelope.sync_directory(destination)
        return {"published": True, "generations": min(len(retained), KEEP)}
