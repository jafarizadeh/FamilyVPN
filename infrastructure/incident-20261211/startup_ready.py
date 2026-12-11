#!/usr/bin/python3
"""Fail closed at boot until NTP, VPN Ethernet and the stored clock agree."""
import json
import math
from pathlib import Path
import sqlite3
import subprocess
import time

DB = Path("/var/lib/bynet/state/state.sqlite3")
SYNC = Path("/run/systemd/timesync/synchronized")

def command(*args):
    return subprocess.check_output(args, text=True, timeout=5)

def ready():
    if not SYNC.is_file() or command("/usr/bin/timedatectl", "show",
            "-p", "NTPSynchronized", "--value").strip() != "yes":
        return False, "waiting for trusted NTP"
    data = json.loads(command("/usr/sbin/ip", "-j", "-4", "addr", "show", "dev", "eth0"))
    if not any(a.get("local") == "192.168.8.213" and a.get("prefixlen") == 24
               for dev in data for a in dev.get("addr_info", [])):
        return False, "waiting for ByNet Ethernet address"
    routes = json.loads(command("/usr/sbin/ip", "-j", "-4", "route", "get",
                                "1.1.1.1", "from", "192.168.8.213"))
    if not any(r.get("dev") == "eth0" and r.get("gateway") == "192.168.8.1" for r in routes):
        return False, "waiting for ByNet Ethernet default route"
    with sqlite3.connect("file:" + str(DB) + "?mode=ro", uri=True, timeout=3) as c:
        saved = dict(c.execute("SELECT key,value FROM meta WHERE key IN ('clock','clock_boot_id')"))
    previous = float(saved["clock"])
    if not math.isfinite(previous):
        return False, "stored clock invalid"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if time.time() <= previous - (5 if saved["clock_boot_id"] == boot else 0):
        return False, "waiting for wall time to catch up with recorded clock"
    return True, "trusted clock and wired route ready"

if __name__ == "__main__":
    last = None
    while True:
        try:
            ok, msg = ready()
        except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, subprocess.SubprocessError):
            ok, msg = False, "waiting for readiness evidence"
        if msg != last:
            print("ByNet: " + msg, flush=True)
            last = msg
        if ok:
            break
        time.sleep(3)
