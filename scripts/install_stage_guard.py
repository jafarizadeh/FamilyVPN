#!/usr/bin/env python3
"""Install/remove a private-stage guard. Dedicated Pi, root, explicit operator only.

The guard is not enabled at boot, does not modify router/firewall rules,
and never restarts Xray automatically. Removal stops the private stage first.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

if __package__:
    from . import private_stage as stage
    from . import check_private_stage as policy
else:
    import private_stage as stage
    import check_private_stage as policy

BASE = Path("/usr/local/lib/familyvpn-stage-guard")
UNITS = Path("/etc/systemd/system")
SERVICE = "familyvpn-stage-guard.service"
TIMER = "familyvpn-stage-guard.timer"
DROP = UNITS / "familyvpn-stage.service.d" / "80-familyvpn-guard.conf"
SOURCES = ("private_stage.py", "check_private_stage.py", "guard_private_stage.py")
MANIFEST = BASE / "manifest.json"


def run(*args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise RuntimeError("guard operation failed: " + args[0])
    return p.stdout


def owned(path, directory=False):
    s = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise RuntimeError("guard path ownership or type changed")


def digest(path):
    owned(path)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unit_text(addr, lan):
    addr, lan = stage.validate_network(str(addr), str(lan), "eth0")
    def exec_line(mode):
        return f"/usr/bin/python3 -B {BASE}/guard_private_stage.py {mode} --listen {addr} --lan {lan}"
    return {
        UNITS / SERVICE: f"""[Unit]
Description=FamilyVPN private-stage policy check

[Service]
Type=oneshot
ExecStart={exec_line("monitor")}
TimeoutStartSec=120
""",
        UNITS / TIMER: f"""[Unit]
Description=Periodic FamilyVPN private-stage policy check

[Timer]
OnActiveSec=5s
OnUnitInactiveSec=30s
AccuracySec=1s
Unit={SERVICE}
""",
        DROP: f"""[Service]
ExecStartPre=+{exec_line("preflight")}
""",
    }


def create(path, content, mode, created):
    with path.open("xb") as f:
        created.append(path)
        f.write(content)
    path.chmod(mode)


def install(addr, lan):
    paths = unit_text(addr, lan)
    # All operations are restricted to new, dedicated names.
    if any(p.exists() or p.is_symlink() for p in (BASE, *paths)):
        raise RuntimeError("guard already exists; refusing overwrite")
    if DROP.parent.exists() or DROP.parent.is_symlink():
        owned(DROP.parent, directory=True)
    owned(stage.P, directory=True)
    owned(stage.P / "deployment.marker")
    if (stage.P / "deployment.marker").read_text() != "familyvpn-stage-v1\n":
        raise RuntimeError("unexpected stage marker")
    policy.audit(addr, lan)
    source_dir = Path(__file__).resolve().parent
    contents = {BASE / n: (source_dir / n).read_bytes() for n in SOURCES}
    contents.update({p: text.encode() for p, text in paths.items()})
    os.umask(0o077)
    created = []
    made_base = False
    made_drop_parent = False
    timer_started = False
    guard_attempted = False
    try:
        BASE.mkdir(mode=0o700)
        made_base = True
        if not DROP.parent.exists():
            DROP.parent.mkdir(mode=0o755)
            DROP.parent.chmod(0o755)
            made_drop_parent = True
        for p, b in contents.items():
            # Record only files we created. No replacement of existing files.
            create(p, b, 0o644 if p in paths else 0o600, created)
        create(MANIFEST, json.dumps({
            "version": 1,
            "drop_parent_created": made_drop_parent,
            "files": {str(p): digest(p) for p in created}
        }, sort_keys=True).encode(), 0o600, created)
        run("systemd-analyze", "verify", str(UNITS / SERVICE), str(UNITS / TIMER),
            str(UNITS / stage.SERVICE))
        run("systemctl", "daemon-reload")
        # A one-shot guard check is mandatory before starting periodic checks.
        guard_attempted = True
        run("systemctl", "start", SERVICE)
        timer_started = True  # stop it on rollback even if start is ambiguous
        run("systemctl", "start", TIMER)
        run("systemctl", "is-active", TIMER)
        print("PRIVATE_STAGE_GUARD_INSTALLED")
    except BaseException:
        # On uncertain stop, keep the guard files for operator recovery.
        if timer_started:
            run("systemctl", "stop", TIMER)
        if guard_attempted:
            run("systemctl", "stop", SERVICE)
        for p in reversed(created):
            p.unlink()
        if made_base:
            BASE.rmdir()
        if made_drop_parent:
            DROP.parent.rmdir()
        run("systemctl", "daemon-reload")
        raise


def remove():
    owned(BASE, directory=True)
    owned(MANIFEST)
    data = json.loads(MANIFEST.read_text())
    wanted = {str(BASE / n) for n in SOURCES} | {str(UNITS / SERVICE), str(UNITS / TIMER), str(DROP)}
    if (data.get("version") != 1 or type(data.get("drop_parent_created")) is not bool
            or set(data.get("files", {})) != wanted):
        raise RuntimeError("unexpected guard manifest")
    for name, value in data["files"].items():
        if digest(Path(name)) != value:
            raise RuntimeError("guard file changed; refusing removal")
    # Disable periodic execution first, then stop only the marked stage.
    run("systemctl", "stop", TIMER)
    run("systemctl", "stop", SERVICE)
    stage.stop_confirmed(stage.SERVICE)
    for name in data["files"]:
        Path(name).unlink()
    MANIFEST.unlink()
    BASE.rmdir()
    if data["drop_parent_created"] and DROP.parent.exists() and not any(DROP.parent.iterdir()):
        DROP.parent.rmdir()
    run("systemctl", "daemon-reload")
    print("PRIVATE_STAGE_GUARD_REMOVED_STAGE_STOPPED")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--listen")
    p.add_argument("--lan")
    p.add_argument("--remove", action="store_true")
    a = p.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Root required on the dedicated test host")
    try:
        if a.remove:
            remove()
        else:
            addr, lan = stage.validate_network(a.listen, a.lan, "eth0")
            install(addr, lan)
    except Exception:
        print("GUARD_INSTALL_OR_REMOVE_FAILED; inspect local service state", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
