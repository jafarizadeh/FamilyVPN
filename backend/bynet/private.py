"""Bounded private files. Never include a path or input value in an error."""
import json
import os
from pathlib import Path
import stat

from .errors import Error, require


def directory(path, create=False):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), "private_state", "Unsafe private directory.")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700,
            "private_state", "Private directory must be owned by this user with mode 0700.")
    return path


def read(path, limit=65536):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_nlink == 1,
                    "private_state", "Unsafe private file.")
            raw = handle.read(limit + 1)
            require(len(raw) <= limit, "private_state", "Private file is too large.")
            return raw.decode("utf-8")
    except (OSError, UnicodeError):
        raise Error("private_state", "Cannot safely read private file.") from None


def write_new(path, value):
    path = Path(path)
    directory(path.parent)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        raise Error("private_state", "Cannot create private file; use a new destination.") from None


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result
    def constant(_):
        raise Error("invalid_request", "Invalid JSON number.")
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
        require(isinstance(value, dict))
        return value
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise Error("invalid_request", "Invalid JSON object.") from None
