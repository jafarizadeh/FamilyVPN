#!/usr/bin/env python3
"""Offline candidate. CLI paths are fixed; injected arguments are for synthetic tests."""
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
import uuid

SOURCES = (Path('/var/lib/bynet/state/state.sqlite3'),
           Path('/var/lib/bynet-activity-history/history.sqlite3'))
DESTINATION = Path('/var/backups/bynet-daily')
NAMES = ('state.sqlite3', 'history.sqlite3')
MAX_BYTES = 256 * 1024 * 1024
SECONDS = 180
GENERATION = re.compile(r'\d{8}T\d{12}Z-[0-9a-f]{32}')
STAGE = re.compile(r'\.stage-[0-9a-f]{32}')
PRUNE = re.compile(r'\.prune-' + GENERATION.pattern)


class BackupError(Exception):
    pass


def check(condition):
    if not condition:
        raise BackupError('backup rejected')


def open_safe(path, flags=os.O_RDONLY, mode=0o600):
    """Walk every component without following filesystem symlinks (Linux)."""
    path = Path(path)
    check(path.is_absolute() and '..' not in path.parts)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        return os.open(path.name, flags | os.O_NOFOLLOW, mode, dir_fd=fd)
    finally:
        os.close(fd)


def regular(fd, limit=None):
    if limit is None:
        limit = MAX_BYTES
    info = os.fstat(fd)
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
          0 <= info.st_size <= limit)
    return info


def private_dir(path):
    fd = open_safe(path, os.O_RDONLY | os.O_DIRECTORY)
    info = os.fstat(fd)
    try:
        check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
    except BaseException:
        os.close(fd)
        raise
    return fd


def deadline_check(deadline):
    check(time.monotonic() < deadline)


@contextlib.contextmanager
def reader(path, deadline):
    fd = open_safe(path)
    db = None
    try:
        regular(fd)
        # Reject sidecar symlinks before SQLite performs recovery/locking checks.
        for suffix in ('-journal', '-wal', '-shm'):
            try:
                side_fd = open_safe(Path(str(path) + suffix))
            except FileNotFoundError:
                continue
            try:
                regular(side_fd)
            finally:
                os.close(side_fd)
        # Only the already opened descriptor is supplied to SQLite. Never use
        # immutable=1: rollback-journal locking and recovery checks must apply.
        db = sqlite3.connect(f'file:/proc/self/fd/{fd}?mode=ro', uri=True, timeout=0)
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        db.execute('PRAGMA query_only=ON')
        check(db.execute('PRAGMA journal_mode').fetchone()[0] == 'delete')
        yield db, fd
    finally:
        if db is not None:
            db.close()
        os.close(fd)


def quick_check(db, deadline):
    deadline_check(deadline)
    check(db.execute('PRAGMA quick_check').fetchall() == [('ok',)])


def snapshot(source, target, deadline):
    with reader(source, deadline) as (src, fd):
        out_fd = open_safe(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        os.close(out_fd)
        dst = sqlite3.connect(target, timeout=0)
        attempts = 0
        def progress(status, remaining, total):
            nonlocal attempts
            deadline_check(deadline)
            regular(fd)
            check(total * src.execute('PRAGMA page_size').fetchone()[0] <= MAX_BYTES)
            check(target.stat().st_size <= MAX_BYTES)
            if status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                attempts += 1
                check(attempts <= 100)
        try:
            dst.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            # max_page_count is adjusted for the source page size before copying.
            page_size = src.execute('PRAGMA page_size').fetchone()[0]
            dst.execute(f'PRAGMA page_size={page_size}')
            dst.execute(f'PRAGMA max_page_count={MAX_BYTES // page_size}')
            src.backup(dst, pages=64, progress=progress, sleep=0.01)
            quick_check(dst, deadline)
        finally:
            dst.close()
    return digest(target, deadline, sync=True)


def digest(path, deadline, sync=False):
    fd = open_safe(path)
    try:
        info = regular(fd)
        check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
        h = hashlib.sha256()
        count = 0
        while True:
            deadline_check(deadline)
            block = os.read(fd, 65536)
            if not block:
                break
            count += len(block)
            check(count <= MAX_BYTES)
            h.update(block)
        check(count == info.st_size)
        if sync:
            os.fsync(fd)
        return {'size': count, 'sha256': h.hexdigest()}
    finally:
        os.close(fd)


def verify_generation(path, deadline):
    fd = private_dir(path)
    try:
        check(set(os.listdir(fd)) == {*NAMES, 'manifest.json'})
        mfd = open_safe(path / 'manifest.json')
        try:
            info = regular(mfd, 4096)
            check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
            manifest = json.loads(os.read(mfd, 4097))
        finally:
            os.close(mfd)
        check(set(manifest) == {'version', 'utc', 'files'} and manifest['version'] == 1)
        stamp = dt.datetime.strptime(manifest['utc'], '%Y-%m-%dT%H:%M:%S.%fZ')
        check(path.name.startswith(stamp.strftime('%Y%m%dT%H%M%S%fZ-')))
        check(set(manifest['files']) == set(NAMES))
        for name in NAMES:
            check(manifest['files'][name] == digest(path / name, deadline))
            with reader(path / name, deadline) as (db, _):
                quick_check(db, deadline)
        return manifest
    finally:
        os.close(fd)


def verify_restore(generation, scratch, *, seconds=SECONDS):
    """Verify copies in a NEW private scratch directory; never restore in place.

    Call only with synthetic fixtures in development. No quota modification.
    Caller removes its scratch directory after inspection.
    """
    deadline = time.monotonic() + seconds
    manifest = verify_generation(generation, deadline)
    parent_fd = open_safe(scratch.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.mkdir(scratch.name, mode=0o700, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    fd = private_dir(scratch)
    os.close(fd)
    for name in NAMES:
        check(snapshot(generation / name, scratch / name, deadline) == manifest['files'][name])


def remove_scratch(path, *, prune=False):
    """Only our unpublished stage or already retired verified generation."""
    check((PRUNE if prune else STAGE).fullmatch(path.name) is not None)
    fd = private_dir(path)
    try:
        entries = set(os.listdir(fd))
        allowed = {*NAMES, 'manifest.json'}
        if not prune:
            allowed |= {name + '-journal' for name in NAMES}
        check(entries <= allowed)
        for entry in entries:
            child = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                info = regular(child, MAX_BYTES + 65536)
                check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
            finally:
                os.close(child)
        for entry in entries:
            os.unlink(entry, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)
    path.rmdir()


def run_backup(*, sources=SOURCES, destination=DESTINATION,
               clock=lambda: dt.datetime.now(dt.timezone.utc), seconds=SECONDS):
    """Injection is exclusively for offline synthetic tests. Destination must exist."""
    check(len(sources) == 2)
    deadline = time.monotonic() + seconds
    root_fd = private_dir(destination)
    lock_fd = None
    stage = None
    try:
        lock_fd = open_safe(destination / '.lock', os.O_RDWR | os.O_CREAT)
        info = regular(lock_fd, 0)
        check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Refuse unknown objects before making any change. Never delete them.
        existing = []
        scratch = []
        for name in os.listdir(root_fd):
            if name == '.lock':
                continue
            if STAGE.fullmatch(name) or PRUNE.fullmatch(name):
                scratch.append(destination / name)
                continue
            check(GENERATION.fullmatch(name) is not None)
            candidate = destination / name
            verify_generation(candidate, deadline)
            existing.append(candidate)
        for path in scratch:
            deadline_check(deadline)
            remove_scratch(path, prune=bool(PRUNE.fullmatch(path.name)))
            os.fsync(root_fd)
        now = clock()
        check(now.tzinfo is not None and now.utcoffset() == dt.timedelta(0))
        name = now.strftime('%Y%m%dT%H%M%S%fZ-') + uuid.uuid4().hex
        stage = destination / ('.stage-' + uuid.uuid4().hex)
        stage.mkdir(mode=0o700)
        os.fsync(root_fd)
        files = {name: snapshot(source, stage / name, deadline)
                 for source, name in zip(sources, NAMES)}
        manifest = {'version': 1, 'utc': now.strftime('%Y-%m-%dT%H:%M:%S.%fZ'), 'files': files}
        mfd = open_safe(stage / 'manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(mfd, 'w') as stream:
            json.dump(manifest, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        stage_fd = private_dir(stage)
        try:
            os.fsync(stage_fd)
        finally:
            os.close(stage_fd)
        deadline_check(deadline)
        final = destination / name
        os.rename(stage, final)
        stage = None
        os.fsync(root_fd)
        verify_generation(final, deadline)
        # Publication and verification succeed before any retention work.
        for old in sorted(existing + [final])[:-7]:
            verify_generation(old, deadline)
            retired = destination / ('.prune-' + old.name)
            check(not os.path.lexists(retired))
            os.rename(old, retired)
            os.fsync(root_fd)
            remove_scratch(retired, prune=True)
            os.fsync(root_fd)
        return final
    finally:
        if stage is not None and stage.exists():
            try:
                remove_scratch(stage)
                os.fsync(root_fd)
            except (OSError, BackupError):
                pass  # Unknown contents are preserved for review.
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(root_fd)


def main():
    os.umask(0o077)
    try:
        check(len(sys.argv) == 1 and os.geteuid() == 0)
        run_backup()
    except Exception:
        print('backup failed', flush=True)
        return 1
    print('backup complete', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
