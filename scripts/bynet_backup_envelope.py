#!/usr/bin/env python3
"""Offline candidate: encrypt a verified generation to a pinned GPG subkey.

No production CLI, automatic transfer, key creation, credential export, or
restore-in-place. Operator review and an independently verified public encryption
key are required before this function may be used on actual backup data.
"""
import contextlib
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import uuid

from scripts import bynet_backup as backup

RECIPIENT = re.compile(r"[0-9A-F]{40}\Z")
FILES = (*backup.NAMES, "manifest.json")
GPG = "/usr/bin/gpg"


def sync_directory(path):
    fd = backup.private_dir(path)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def locked_directory(path, lock_name, *, shared=False, create=False):
    fd = backup.private_dir(path)
    lock = None
    try:
        flags = os.O_RDWR | os.O_CREAT if create else os.O_RDONLY
        lock = backup.open_safe(path / lock_name, flags)
        info = backup.regular(lock, 0)
        backup.check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
        fcntl.flock(lock, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        yield
    finally:
        if lock is not None:
            os.close(lock)
        os.close(fd)


def encrypt_one(source, target, keyring, recipient, deadline):
    backup.deadline_check(deadline)
    sfd = backup.open_safe(source)
    try:
        info = backup.regular(sfd)
        backup.check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
        ofd = backup.open_safe(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            cmd = [GPG, "--no-options", "--homedir", str(keyring), "--batch", "--no-tty",
                   "--no-encrypt-to", "--no-auto-key-locate", "--trust-model", "always",
                   "--compress-algo", "none", "--recipient", recipient + "!",
                   "--output", "-", "--encrypt"]
            result = subprocess.run(cmd, stdin=sfd, stdout=ofd, stderr=subprocess.DEVNULL,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                    timeout=max(0.01, deadline - time.monotonic()), check=False)
            backup.check(result.returncode == 0)
            encrypted = os.fstat(ofd)
            backup.check(0 < encrypted.st_size <= info.st_size + 65536)
            os.fsync(ofd)
        finally:
            os.close(ofd)
    finally:
        os.close(sfd)


def export_generation(generation, destination, keyring, recipient, *, seconds=180):
    """Encrypt three fixed files; publish a new ciphertext-only generation.

    All paths are trusted operator-controlled private directories; GPG receives
    a previously authenticated exact encryption-subkey fingerprint. Shared
    source lock prevents cooperating backup retention during verification/export.
    No plaintext is copied to the destination and no network is used.
    """
    generation, destination, keyring = map(Path, (generation, destination, keyring))
    backup.check(all(p.is_absolute() and ".." not in p.parts
                     for p in (generation, destination, keyring)))
    backup.check(backup.GENERATION.fullmatch(generation.name) is not None)
    backup.check(isinstance(recipient, str) and RECIPIENT.fullmatch(recipient) is not None)
    roots = (generation.parent, destination, keyring)
    backup.check(all(not a.is_relative_to(b) and not b.is_relative_to(a)
                     for i, a in enumerate(roots) for b in roots[i+1:]))
    for p in roots:
        fd = backup.private_dir(p)
        os.close(fd)
    deadline = time.monotonic() + seconds
    final = destination / generation.name
    stage = destination / (".encrypted-stage-" + uuid.uuid4().hex)
    with locked_directory(generation.parent, ".lock", shared=True), \
         locked_directory(destination, ".export.lock", create=True):
        backup.check(not os.path.lexists(final))
        before = backup.verify_generation(generation, deadline)
        stage.mkdir(mode=0o700)
        try:
            for name in FILES:
                encrypt_one(generation / name, stage / (name + ".gpg"), keyring, recipient, deadline)
            backup.check(backup.verify_generation(generation, deadline) == before)
            backup.check(set(p.name for p in stage.iterdir()) == {n + ".gpg" for n in FILES})
            sync_directory(stage)
            backup.deadline_check(deadline)
            backup.check(not os.path.lexists(final))
            os.rename(stage, final)
            sync_directory(destination)
        finally:
            if stage.exists():
                # Remove only files created by this invocation, never an unknown
                # directory or previous generation.
                for name in FILES:
                    p = stage / (name + ".gpg")
                    if p.exists():
                        info = p.lstat()
                        backup.check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                                     and info.st_nlink == 1)
                        p.unlink()
                stage.rmdir()
    return final


def _read_decryption_status(process, read_fd, deadline):
    """Bound machine-status output; never echo key identifiers or diagnostics."""
    import selectors
    data = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(read_fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            backup.check(remaining > 0 and bool(selector.select(remaining)))
            chunk = os.read(read_fd, min(4096, 65537 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            backup.check(len(data) <= 65536)
    backup.check(process.wait(timeout=max(0.01, deadline - time.monotonic())) == 0)
    return bytes(data)


def decrypt_verified_file(source, target, keyring, recipient, maximum, deadline):
    """Accept only the currently supported integrity-protected OpenPGP format."""
    backup.deadline_check(deadline)
    with contextlib.ExitStack() as stack:
        sfd = backup.open_safe(source, os.O_RDONLY | os.O_NONBLOCK)
        stack.callback(os.close, sfd)
        info = backup.regular(sfd, maximum + 65536)
        backup.check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
        ofd = backup.open_safe(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        stack.callback(os.close, ofd)
        rfd, wfd = os.pipe()
        stack.callback(os.close, rfd)
        try:
            cmd = [GPG, "--no-options", "--homedir", str(keyring), "--batch", "--no-tty",
                   "--no-auto-key-locate", "--pinentry-mode", "error",
                   "--max-output", str(maximum), "--status-fd", str(wfd),
                   "--output", "-", "--decrypt"]
            process = subprocess.Popen(cmd, stdin=sfd, stdout=ofd,
                                       stderr=subprocess.DEVNULL, pass_fds=(wfd,),
                                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        finally:
            os.close(wfd)
        try:
            status = _read_decryption_status(process, rfd, deadline)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        rows = [line.split() for line in status.splitlines()]
        backup.check(all(len(row) >= 2 and row[0] == b"[GNUPG:]" for row in rows))
        tags = [row[1] for row in rows]
        # The sender currently emits the classic integrity-protected format.
        # Unknown variants (including future AEAD-only status patterns) fail
        # closed until separately reviewed, rather than weakening verification.
        backup.check(tags.count(b"DECRYPTION_OKAY") == 1 and tags.count(b"GOODMDC") == 1
                     and tags.count(b"DECRYPTION_KEY") == 1
                     and not set(tags) & {b"BADMDC", b"ERRMDC", b"DECRYPTION_FAILED", b"ERROR", b"FAILURE"})
        key_row = next(row for row in rows if row[1] == b"DECRYPTION_KEY")
        backup.check(len(key_row) >= 3 and key_row[2] == recipient.encode("ascii"))
        backup.check(0 < os.fstat(ofd).st_size <= maximum)
        os.fsync(ofd)


def verify_encrypted_generation(encrypted, scratch_parent, keyring, recipient, *, seconds=180):
    """Verify a ciphertext-only generation in disposable private scratch space.

    No installation, network, live database overwrite, or implicit key lookup.
    The recovery host must provide an approved encrypted or RAM-backed scratch
    filesystem and an unlocked, independently verified recovery key.
    """
    import tempfile
    encrypted, scratch_parent, keyring = map(Path, (encrypted, scratch_parent, keyring))
    backup.check(all(p.is_absolute() and ".." not in p.parts
                     for p in (encrypted, scratch_parent, keyring)))
    backup.check(backup.GENERATION.fullmatch(encrypted.name) is not None)
    backup.check(isinstance(recipient, str) and RECIPIENT.fullmatch(recipient) is not None)
    roots = (encrypted, scratch_parent, keyring)
    backup.check(all(not a.is_relative_to(b) and not b.is_relative_to(a)
                     for i, a in enumerate(roots) for b in roots[i+1:]))
    for p in roots:
        fd = backup.private_dir(p)
        os.close(fd)
    fd = backup.private_dir(encrypted)
    try:
        backup.check(set(os.listdir(fd)) == {name + ".gpg" for name in FILES})
    finally:
        os.close(fd)
    deadline = time.monotonic() + seconds
    # Temporary plaintext exists only in this freshly created private directory.
    # Removal is not secure erasure: the operator must choose safe scratch storage.
    with tempfile.TemporaryDirectory(prefix=".bynet-verify-", dir=scratch_parent) as temp:
        base = Path(temp)
        generation = base / encrypted.name
        generation.mkdir(mode=0o700)
        for name in FILES:
            limit = 4096 if name == "manifest.json" else backup.MAX_BYTES
            decrypt_verified_file(encrypted / (name + ".gpg"), generation / name,
                                  keyring, recipient, limit, deadline)
        manifest = backup.verify_generation(generation, deadline)
        backup.verify_restore(generation, base / "restore", seconds=deadline - time.monotonic())
        return {"verified": True, "files": len(manifest["files"]),
                "bytes": sum(entry["size"] for entry in manifest["files"].values())}
