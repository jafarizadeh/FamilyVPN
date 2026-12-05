"""Private administrator password and short-lived in-memory sessions.

The existing random administrator token is retained for technical clients and
operator recovery. Password setup is local and interactive, not an HTTP route.
"""
from collections import deque
import getpass
import hashlib
import hmac
import re
import secrets
import sys
import threading
import time
import warnings

from .errors import Error, require
from .state import TOKEN, digest

PASSWORD_KEY = "admin_password_v1"
RECORD = re.compile(r"scrypt-v1:([a-f0-9]{32}):([a-f0-9]{64})\Z")
SESSION_SECONDS = 3600
MAX_SESSIONS = 32
ATTEMPTS = 5
WINDOW = 60


def valid_password(value):
    return (type(value) is str and 12 <= len(value) <= 128
            and not any(ord(c) < 32 or ord(c) == 127 for c in value)
            and not any(0xD800 <= ord(c) <= 0xDFFF for c in value))


def derive(value, salt):
    # Fixed work factor and bounded memory. Only one concurrent verification
    # per private HTTP server; never hold the SQLite lock during the KDF.
    return hashlib.scrypt(value.encode("utf-8"), salt=salt, n=2**16, r=8,
                          p=2, maxmem=96*1024*1024, dklen=32)


def read_record(store):
    with store.lock:
        row = store.db.execute("SELECT value FROM meta WHERE key=?", (PASSWORD_KEY,)).fetchone()
    if row is None:
        return None
    require(type(row[0]) is str and RECORD.fullmatch(row[0]) is not None,
            "password_unavailable", "Administrator password unavailable.", 503)
    return row[0]


def set_password(store, value):
    require(valid_password(value), "invalid_password",
            "Use 12 to 128 characters without control characters.")
    salt = secrets.token_bytes(16)
    record = "scrypt-v1:" + salt.hex() + ":" + derive(value, salt).hex()
    with store.transaction():
        store.db.execute("INSERT INTO meta(key,value) VALUES (?,?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (PASSWORD_KEY, record))


def prompt_password(store):
    require(sys.stdin.isatty(), "terminal_required", "Use an interactive local terminal.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        first = getpass.getpass("New administrator password (12-128 characters): ")
        second = getpass.getpass("Repeat password: ")
    require(hmac.compare_digest(first.encode("utf-8"), second.encode("utf-8")),
            "password_mismatch", "Passwords do not match.")
    set_password(store, first)


class Sessions:
    def __init__(self, *, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.Lock()
        self.verify_lock = threading.Lock()
        self.attempts = deque()
        self.sessions = {}

    def _prune(self, now):
        for key, (expiry, _) in list(self.sessions.items()):
            if expiry <= now:
                del self.sessions[key]

    def login(self, store, data):
        require(type(data) is dict and set(data) == {"password"})
        # Limit the whole private listener, not a forgeable forwarded IP.
        # Fail fast under concurrent requests; no queue of expensive KDFs.
        require(self.verify_lock.acquire(blocking=False), "rate_limit",
                "Too many sign-in attempts. Try again shortly.", 429)
        try:
            now = self.clock()
            with self.lock:
                while self.attempts and self.attempts[0] <= now - WINDOW:
                    self.attempts.popleft()
                require(len(self.attempts) < ATTEMPTS, "rate_limit",
                        "Too many sign-in attempts. Try again shortly.", 429)
                self.attempts.append(now)
            record = read_record(store)
            require(record is not None, "password_setup_required",
                    "Set the administrator password in a private local terminal first.", 503)
            password = data["password"]
            require(valid_password(password), "unauthorized", "Administrator sign-in rejected.", 401)
            salt, expected = RECORD.fullmatch(record).groups()
            ok = hmac.compare_digest(derive(password, bytes.fromhex(salt)), bytes.fromhex(expected))
            require(ok, "unauthorized", "Administrator sign-in rejected.", 401)
            # Password changes invalidate existing sessions and in-flight logins.
            with store.lock:
                require(read_record(store) == record, "unauthorized", "Administrator sign-in rejected.", 401)
                with self.lock:
                    now = self.clock()
                    self._prune(now)
                    self.sessions = {key: pair for key,pair in self.sessions.items() if pair[1] == record}
                    require(len(self.sessions) < MAX_SESSIONS, "rate_limit",
                            "Too many active administrator sessions.", 429)
                    token = secrets.token_urlsafe(32)
                    self.sessions[digest(token)] = (now + SESSION_SECONDS, record)
            return {"session_token": token, "expires_in": SESSION_SECONDS}
        finally:
            self.verify_lock.release()

    def authorize(self, store, token):
        if type(token) is not str or TOKEN.fullmatch(token) is None:
            return False
        key = digest(token)
        with store.lock:
            with self.lock:
                self._prune(self.clock())
                pair = self.sessions.get(key)
                if pair is None:
                    return False
                if read_record(store) != pair[1]:
                    self.sessions.pop(key, None)
                    return False
                return True

    def logout(self, token):
        if type(token) is str and TOKEN.fullmatch(token) is not None:
            with self.lock:
                self.sessions.pop(digest(token), None)
