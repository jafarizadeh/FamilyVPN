#!/usr/bin/env python3
"""Enter OVH certificate credentials locally, without command-line secrets."""
import argparse
import getpass
import os
from pathlib import Path
import re
import stat
import sys

KEY = re.compile(r"[A-Za-z0-9]{16,128}\Z")
FIELDS = ("application_key", "application_secret", "consumer_key")

def save_credentials(path, values):
    path = Path(path).absolute()
    if set(values) != set(FIELDS) or any(not isinstance(v, str) or not KEY.fullmatch(v) for v in values.values()):
        raise ValueError("Invalid credential format.")
    if path.name in ("", ".", ".."):
        raise ValueError("Invalid destination.")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    created = False
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Destination directory must be owned by this user with mode 0700.")
        out = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        created = True
        data = "dns_ovh_endpoint = ovh-eu\n" + "".join("dns_ovh_" + k + " = " + values[k] + "\n" for k in FIELDS)
        with os.fdopen(out, "w", encoding="ascii") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(fd)
    except BaseException:
        if created:
            os.unlink(path.name, dir_fd=fd)
        raise
    finally:
        os.close(fd)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        parser.error("Use an interactive local terminal. Credentials must not be piped.")
    print("ByNet: OVH DNS certificate credentials")
    print("Paste each value from your OVH API token page. Input is hidden.")
    print("Do not enter your OVH account password or the DynHost password.")
    values = {}
    try:
        for field in FIELDS:
            values[field] = getpass.getpass(field.replace("_", " ").title() + ": ").strip()
        save_credentials(args.output, values)
        print("Saved privately. No credential values have been displayed.")
        code = 0
    except (ValueError, OSError):
        print("Could not save credentials. Check the format and the private output directory; an existing file is never overwritten.")
        code = 1
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        code = 1
    finally:
        values.clear()
    try:
        input("Press Enter to close.")
    except (EOFError, KeyboardInterrupt):
        pass
    return code

if __name__ == "__main__":
    raise SystemExit(main())
