#!/usr/bin/env python3
"""Publish the isolated production Certbot lineage to ByNet. Linux only."""
import argparse
import ctypes
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import re
import ssl
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.bynet import private, runtime
from backend.bynet.errors import Error
from scripts.bynet_domain_profile import hostname

PRODUCTION = Path("/var/lib/bynet-acme/config/production")
FILES = ("fullchain.pem", "privkey.pem")
RUNTIME_UNIT = "bynet-runtime.service"
TARGETS = {
    RUNTIME_UNIT: ("bynet", Path("/var/lib/bynet-public-tls")),
    "bynet-public-gateway.service": ("bynet-public", Path("/var/lib/bynet-gateway-tls")),
}
LIMIT = 16384


def check(ok):
    if not ok:
        raise ValueError("Unsafe or unexpected certificate deployment state.")


def trusted_path(path):
    check(path.is_absolute() and ".." not in path.parts)
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
              and not info.st_mode & 0o022)


def material_file(path, uid, modes):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == uid
              and stat.S_IMODE(info.st_mode) in modes and 0 < info.st_size <= LIMIT)
        data = stream.read(LIMIT + 1)
        check(len(data) == info.st_size)
        return data


def lineage(config):
    live = config / "live" / "bynet"
    archive = config / "archive" / "bynet"
    trusted_path(live)
    trusted_path(archive)
    generations, pair = [], []
    for name in FILES:
        link = live / name
        info = link.lstat()
        check(stat.S_ISLNK(info.st_mode) and info.st_uid == os.geteuid())
        basename = name.removesuffix(".pem")
        match = re.fullmatch(r"\.\./\.\./archive/bynet/(" + basename +
                             r"([1-9][0-9]{0,8})\.pem)", os.readlink(link))
        check(match is not None)
        generations.append(match[2])
        modes = (0o400, 0o600) if name == "privkey.pem" else (0o400, 0o600, 0o444, 0o644)
        pair.append(material_file(archive / match[1], os.geteuid(), modes))
    check(generations[0] == generations[1])
    return tuple(pair)


def published(path, uid):
    info = path.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
          and stat.S_IMODE(info.st_mode) == 0o711 and set(os.listdir(path)) == set(FILES))
    return tuple(material_file(path / name, uid, (0o400,)) for name in FILES)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exchange(a, b):
    # Both names remain present, including across a crash. Never fall back to
    # a pair of renames that leaves an absent active directory between them.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(a), -100, os.fsencode(b), 2) != 0:
        raise OSError(ctypes.get_errno(), "Directory exchange failed")


def write_pair(stage, pair):
    stage.mkdir(mode=0o700)
    for filename, data in zip(FILES, pair):
        private.write_new(stage / filename, data.decode("ascii"))


def verify(pair, name, workspace):
    stage = workspace / "pair"
    write_pair(stage, pair)
    checks = workspace / "checks"
    checks.mkdir(mode=0o700)
    settings = SimpleNamespace(certificate_file=str(stage / FILES[0]), key_file=str(stage / FILES[1]),
                               server_name=name, tls_trust="system")
    runtime.tls_preflight(settings, checks)
    leaf = ssl.PEM_cert_to_DER_cert((checks / "certificate-0.pem").read_text("ascii"))
    return stage, hashlib.sha256(leaf).hexdigest()


def assign(stage, uid):
    for name in FILES:
        with (stage / name).open("rb") as stream:
            os.fchmod(stream.fileno(), 0o400)
            os.fchown(stream.fileno(), uid, -1)
            os.fsync(stream.fileno())
    stage.chmod(0o711)
    sync_dir(stage)


def rotate(stage, active, current, standby, uid):
    # Snapshot the old material before publishing. The consumer owns its
    # files; publish only fresh inodes from the inaccessible temporary tree.
    backup = stage.parent / "backup"
    write_pair(backup, active)
    assign(backup, uid)
    assign(stage, uid)
    had_standby = os.path.lexists(standby)
    if had_standby:
        published(standby, uid)
        exchange(backup, standby)
    else:
        backup.rename(standby)
    try:
        sync_dir(current.parent)
        exchange(stage, current)
    except OSError:
        if had_standby:
            exchange(backup, standby)
        else:
            standby.rename(backup)
        sync_dir(current.parent)
        raise
    sync_dir(current.parent)


def service(action, unit):
    check(unit == "bynet-public-gateway.service" and action in ("is-active", "try-restart"))
    subprocess.run(["/usr/bin/systemctl", action, unit], check=True, timeout=100,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def pending_marker(path):
    if not os.path.lexists(path):
        return None
    raw = material_file(path, os.geteuid(), (0o600,))
    check(re.fullmatch(rb"[0-9a-f]{64}\n", raw))
    return raw.decode("ascii").strip()


def record_intent(marker, desired, workspace):
    # Publish a synced marker atomically. An interrupted write cannot leave a
    # partial marker blocking reconciliation.
    intent = workspace / "intent"
    private.write_new(intent, desired + "\n")
    intent.replace(marker)
    sync_dir(marker.parent)


def deploy(destination, uid, name, action, config=PRODUCTION, expected=None, unit=RUNTIME_UNIT):
    lock = os.open(destination, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current, standby = destination / "current", destination / "standby"
        marker = destination / "activation-pending"
        pending = pending_marker(marker)
        active = published(current, uid) if os.path.lexists(current) else None
        check(active is not None or not os.path.lexists(standby) and not pending)
        if action == "rollback":
            pair = published(standby, uid)
        elif action == "confirm":
            check(unit == RUNTIME_UNIT and active is not None)
            pair = active
        else:
            pair = lineage(config)
        with tempfile.TemporaryDirectory(prefix=".prepare-", dir=destination) as tmp:
            stage, fingerprint = verify(pair, name, Path(tmp))
            if action == "confirm":
                check(expected == fingerprint and pending == hashlib.sha256(pair[0]).hexdigest())
                marker.unlink()
                sync_dir(destination)
                return "operator-confirmed", fingerprint
            if action == "dry-run":
                return "validated", fingerprint
            if action == "rollback":
                check(expected == fingerprint and active is not None and pair != active)
                # Keep the original standby intact if rollback is interrupted.
                assign(stage, uid)
                if unit == RUNTIME_UNIT:
                    record_intent(marker, hashlib.sha256(pair[0]).hexdigest(), Path(tmp))
                exchange(stage, current)
                if pending and unit != RUNTIME_UNIT:
                    marker.unlink()
                sync_dir(destination)
                if unit == RUNTIME_UNIT:
                    return "restored-runtime-verification-pending", fingerprint
                return "restored-files", fingerprint
            if action == "install":
                if pair == active:
                    return "unchanged", fingerprint
                check(active is None)
                assign(stage, uid)
                stage.rename(current)
                sync_dir(destination)
                return "installed", fingerprint
            check(action == "renew" and active is not None)
            # A newer issuance must not overwrite standby while deployment of
            # an earlier certificate still needs operator recovery.
            desired = hashlib.sha256(pair[0]).hexdigest()
            check(pending is None or pending == desired)
            if pair == active and not pending:
                return "unchanged", fingerprint
            if unit != RUNTIME_UNIT:
                service("is-active", unit)
            if not pending:
                record_intent(marker, desired, Path(tmp))
            if pair != active:
                rotate(stage, active, current, standby, uid)
            if unit == RUNTIME_UNIT:
                # A graceful controller shutdown can reserve unused quota or
                # fault an unused timed device. Never stop runtime for renewal.
                return "runtime-verification-pending", fingerprint
            service("try-restart", unit)
            service("is-active", unit)
            marker.unlink()
            sync_dir(destination)
            return "refreshed", fingerprint
    finally:
        os.close(lock)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--service", choices=tuple(TARGETS), default=RUNTIME_UNIT)
    parser.add_argument("--runtime-uid", required=True, type=int)
    parser.add_argument("--server-name", required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    for mode in ("dry-run", "install", "renew"):
        group.add_argument("--" + mode, action="store_const", const=mode, dest="action")
    group.add_argument("--rollback", metavar="PREVIOUS_LEAF_SHA256")
    group.add_argument("--confirm-served", metavar="OBSERVED_LEAF_SHA256")
    args = parser.parse_args(argv)
    try:
        check(sys.platform == "linux" and os.geteuid() == 0)
        account, destination = TARGETS[args.service]
        check(args.runtime_uid > 0 and pwd.getpwnam(account).pw_uid == args.runtime_uid)
        hostname(args.server_name, public_endpoint=True)
        check(args.destination == destination)
        trusted_path(args.destination)
        check(stat.S_IMODE(args.destination.lstat().st_mode) == 0o711)
        expected = args.rollback if args.rollback is not None else args.confirm_served
        check(expected is None or re.fullmatch(r"[a-f0-9]{64}", expected))
        action = "rollback" if args.rollback is not None else "confirm" if args.confirm_served is not None else args.action
        # OpenSSL must see installed OS trust, regardless of inherited shell
        # variables. This CLI has no input path or alternate trust-store flags.
        os.environ.clear()
        os.environ.update(PATH="/usr/bin:/bin", LC_ALL="C")
        os.umask(0o077)
        result, digest = deploy(args.destination, args.runtime_uid, args.server_name,
                                action, expected=expected, unit=args.service)
        print(result, digest)
        # Keep unattended runtime publication visibly pending until the
        # operator's independent served-certificate observation is recorded.
        return 3 if result.endswith("runtime-verification-pending") else 0
    except (OSError, KeyError, ValueError, Error, AttributeError, subprocess.SubprocessError):
        print("Certificate operation failed. Inspect deployment and ByNet unit state locally.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
