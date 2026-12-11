#!/usr/bin/env python3
"""Pull only a complete verified ByNet backup; never change server state."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile

SSH = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
       "-o", "ConnectTimeout=8", "rpi@192.168.1.62"]
REMOTE = "/var/backups/bynet-daily/"
GEN = re.compile(r"\d{8}T\d{12}Z-[a-f0-9]{32}")
FILES = ("state.sqlite3", "history.sqlite3")
MAX_BYTES = 256 * 1024 * 1024
BASE = Path.home() / ".local/share/bynet-backups"

def verify(path, info):
    if (path.is_symlink() or not path.is_file() or path.stat().st_size != info["size"]
            or info["size"] > MAX_BYTES or path.stat().st_mode & 0o077):
        raise RuntimeError("Backup file safety or size check failed")
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != info["sha256"]:
            raise RuntimeError("Backup hash mismatch")
    with sqlite3.connect("file:" + str(path) + "?mode=ro&immutable=1", uri=True) as db:
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RuntimeError("Detached SQLite integrity check failed")

def main():
    os.umask(0o077)
    BASE.mkdir(parents=True, mode=0o700, exist_ok=True)
    if BASE.is_symlink() or BASE.stat().st_uid != os.getuid() or BASE.stat().st_mode & 0o077:
        raise RuntimeError("Backup destination is not private")
    names = subprocess.check_output(SSH + ["sudo -n ls -1t " + REMOTE],
                                   text=True, timeout=15).splitlines()
    name = next(n for n in names if GEN.fullmatch(n))
    path = BASE / name
    raw = subprocess.check_output(SSH + ["sudo -n cat " + REMOTE + name + "/manifest.json"],
                                  timeout=15)
    manifest = json.loads(raw)
    if (len(raw) > 4096 or manifest.get("version") != 1
            or set(manifest.get("files", {})) != set(FILES)):
        raise RuntimeError("Invalid manifest")
    stamp = datetime.datetime.strptime(manifest["utc"], "%Y-%m-%dT%H:%M:%S.%fZ")
    if not name.startswith(stamp.strftime("%Y%m%dT%H%M%S%fZ-")):
        raise RuntimeError("Backup manifest time mismatch")
    for item in manifest["files"].values():
        if (type(item.get("size")) is not int or not 0 < item["size"] <= MAX_BYTES
                or not re.fullmatch(r"[a-f0-9]{64}", item.get("sha256", ""))):
            raise RuntimeError("Unsafe manifest entry")
    if path.exists():
        if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o077:
            raise RuntimeError("Existing backup destination is unsafe")
        if json.loads((path / "manifest.json").read_text()) != manifest:
            raise RuntimeError("Existing generation differs")
        for file in FILES:
            verify(path / file, manifest["files"][file])
        print("Latest backup already present and verified", name)
        return
    if shutil.disk_usage(BASE).free < 2 * sum(x["size"] for x in manifest["files"].values()) + 1024**3:
        raise RuntimeError("Insufficient free space")
    with tempfile.TemporaryDirectory(prefix=".copy-", dir=BASE) as tmp:
        stage = Path(tmp) / name
        stage.mkdir(mode=0o700)
        for file in FILES:
            target = stage / file
            with target.open("xb") as f:
                os.fchmod(f.fileno(), 0o600)
                subprocess.run(SSH + ["sudo -n cat " + REMOTE + name + "/" + file],
                               stdout=f, stderr=subprocess.PIPE, timeout=120, check=True)
                f.flush()
                os.fsync(f.fileno())
            verify(target, manifest["files"][file])
        with (stage / "manifest.json").open("xb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        if path.exists():
            raise RuntimeError("Concurrent publication")
        stage.rename(path)
    print("Off-device backup verified", name)

if __name__ == "__main__":
    main()
