#!/usr/bin/env python3
"""Owner-only interactive ByNet recovery-key ceremony on the approved desktop.

Run in a local terminal, never from an unattended or remote agent process.
No passphrase is accepted as a command argument or stored by this program.
Only the public certificate and its fingerprint are exported.
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

UID_TEXT = "ByNet Backup Recovery"
GPG = "/usr/bin/gpg"
FPR = re.compile(r"[0-9A-F]{40}\Z")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def private_directory(path):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid()
            and stat.S_IMODE(s.st_mode) == 0o700, "Unexpected private directory permissions.")


def parse_public_listing(raw, now):
    primaries, subkeys, identities = [], [], []
    current = None
    for line in raw.splitlines():
        fields = line.split(":")
        kind = fields[0]
        if kind in ("pub", "sub"):
            require(len(fields) > 11, "Unexpected public-key listing.")
            current = dict(kind=kind, validity=fields[1], algorithm=fields[3],
                           expires=fields[6], caps=fields[11], fingerprint=None)
            (primaries if kind == "pub" else subkeys).append(current)
        elif kind == "fpr" and current is not None:
            require(len(fields) > 9 and FPR.fullmatch(fields[9]) is not None
                    and current["fingerprint"] is None, "Unexpected fingerprint.")
            current["fingerprint"] = fields[9]
        elif kind == "uid":
            require(len(fields) > 9, "Unexpected user ID.")
            identities.append(fields[9])
            current = None
    if not primaries:
        require(not subkeys and not identities, "Unexpected public-key listing.")
        return None, None
    require(len(primaries) == 1 and len(subkeys) <= 1 and identities == [UID_TEXT],
            "Keyring is not dedicated to ByNet recovery. Stop and review locally.")
    primary = primaries[0]
    for key in primaries + subkeys:
        require(key["fingerprint"] and key["validity"] not in ("r", "e", "d", "i")
                and key["expires"].isdigit() and int(key["expires"]) > now,
                "Invalid or expired recovery key. Stop and review locally.")
    require(primary["algorithm"] == "22" and "c" in primary["caps"],
            "Unexpected primary-key algorithm or capability.")
    if subkeys:
        require(subkeys[0]["algorithm"] == "18" and "e" in subkeys[0]["caps"],
                "Unexpected encryption subkey.")
    return primary, subkeys[0] if subkeys else None


def write_public_file(path, data):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            s = os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid()
                    and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1
                    and s.st_size <= 65536 and f.read(65537) == data,
                    "Existing public artifact differs. Stop and review; no overwrite.")
        return
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def main():
    require(len(sys.argv) == 1 and os.geteuid() != 0 and sys.stdin.isatty()
            and sys.stdout.isatty(), "Run this interactively in your own Ubuntu terminal (not sudo).")
    root = Path.home() / ".local/share/bynet/offdevice-backup"
    keyring = root / "recovery-keyring"
    for path in (root.parent, root, keyring):
        private_directory(path)
    os.umask(0o077)
    os.environ["GPG_TTY"] = os.ttyname(sys.stdin.fileno())
    base = [GPG, "--no-options", "--homedir", str(keyring)]

    def listing():
        result = subprocess.run(base + ["--batch", "--with-colons", "--with-fingerprint",
                                        "--with-subkey-fingerprint", "--list-keys"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=15)
        return parse_public_listing(result.stdout.decode("utf-8"), time.time())

    print("Use a strong, NON-EMPTY recovery passphrase in the local GnuPG prompt.")
    print("Keep it in your password manager or another safe location; never paste it into chat.")
    print("Only the public encryption key will be shared with Raspberry Pi.")
    require(input("Type YES to proceed: ").strip() == "YES", "Canceled.")
    primary, subkey = listing()
    if primary is None:
        subprocess.run(base + ["--pinentry-mode", "ask", "--quick-generate-key",
                               UID_TEXT, "ed25519", "cert", "2y"], check=True)
        primary, subkey = listing()
    require(primary is not None, "Primary key was not created.")
    if subkey is None:
        subprocess.run(base + ["--pinentry-mode", "ask", "--quick-add-key",
                               primary["fingerprint"], "cv25519", "encr", "2y"], check=True)
        primary, subkey = listing()
    require(primary is not None and subkey is not None, "Encryption subkey was not created.")
    public = subprocess.run(base + ["--batch", "--armor", "--export", primary["fingerprint"]],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            check=True, timeout=15).stdout
    require(0 < len(public) <= 65536 and public.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"),
            "Public key export failed.")
    record = {"version": 1, "primary_fingerprint": primary["fingerprint"],
              "recipient_fingerprint": subkey["fingerprint"], "expires_unix": int(subkey["expires"])}
    print("Public encryption-subkey fingerprint:", record["recipient_fingerprint"])
    require(input("Confirm the passphrase is non-empty, safely recorded, and the public key may be enrolled. Type YES: ").strip() == "YES",
            "Public enrollment canceled; existing keyring retained.")
    write_public_file(root / "recipient-public.asc", public)
    write_public_file(root / "recipient.json", (json.dumps(record, sort_keys=True) + "\n").encode())
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    print("BYNET_RECOVERY_KEY_READY. Tell ChatGPT that the local setup succeeded; do not send your passphrase.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError, UnicodeError, EOFError) as exc:
        # Never echo GPG status data or potentially sensitive command arguments.
        print("Key setup stopped. Review the local terminal and retain the existing keyring.")
        raise SystemExit(1) from None
