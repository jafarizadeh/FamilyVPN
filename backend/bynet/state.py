"""Transactional policy, scoped token authentication and durable epoch accounting."""
import base64
import contextlib
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import threading
import time
import uuid

from scripts.generate_client_profile import core_version, ProfileError
from .errors import Error, require, unavailable
from . import private

MAX_BYTES = 2**60
MAX_DEVICES = 20
MAX_HISTORY_BYTES = 2**63 - 1
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z", re.ASCII)


_PROCESS_CLOCK_ID = "process-" + secrets.token_hex(16)


def system_boot_id():
    """Only share monotonic readings across processes whose boot is known."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
            return str(uuid.UUID(stream.read(64).strip()))
    except (OSError, ValueError, UnicodeError):
        # The API can also run on hosts without Linux boot metadata. A live
        # process always stays on one boot, even when other processes cannot
        # establish that they share its monotonic origin.
        return _PROCESS_CLOCK_ID


def clock_observation(clock, monotonic):
    # The wall value must be sampled first. It then never leads the actual
    # wall time at its paired monotonic instant merely because a read was slow.
    wall = float(clock())
    moment = float(monotonic())
    require(math.isfinite(wall) and math.isfinite(moment), "clock", "Clock observation unavailable.", 503)
    return wall, moment


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def stamp(value):
    return None if value is None else datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def date(value):
    if value is None:
        return None
    require(isinstance(value, str) and len(value) <= 32 and value.endswith("Z"))
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
        require(parsed.tzinfo == timezone.utc and 2000 <= parsed.year <= 2100)
        return parsed.timestamp()
    except (ValueError, OverflowError):
        raise Error("invalid_request", "Invalid UTC timestamp.") from None


def number(value, maximum):
    require(value is None or type(value) is int and 1 <= value <= maximum)
    return value


def validate_policy(data):
    return {"quota_bytes": number(data.get("quota_bytes"), MAX_BYTES),
            "validity_seconds": number(data.get("validity_seconds"), 10 * 366 * 86400),
            "absolute_expiry": date(data.get("expires_at"))}


def validate_endpoint_mode(value, target):
    require(type(value) is str and value in ("default", "direct_ip"))
    require(value != "direct_ip" or target == "1.14.7",
            "unsupported_core", "Direct-IP trials require stable sing-box 1.14.7.")
    return value


def validate_create(data):
    require(isinstance(data, dict) and set(data) <= {
        "owner_label", "label", "platform", "core_version", "quota_bytes", "validity_seconds", "expires_at", "endpoint_mode"})
    for key in ("owner_label", "label"):
        val = data.get(key)
        require(isinstance(val, str) and 1 <= len(val.strip()) <= 80 and not any(ord(c) < 32 or ord(c) == 127 for c in val))
    require(data.get("platform") in ("android", "ios"))
    require(isinstance(data.get("core_version"), str) and len(data["core_version"]) <= 64,
            "unsupported_core", "Use stable sing-box 1.12.x or 1.14.7.")
    try:
        target = core_version(data.get("core_version"))
    except (ProfileError, ValueError, TypeError):
        raise Error("unsupported_core", "Use stable sing-box 1.12.x or 1.14.7.") from None
    require(re.fullmatch(r"(?:1\.12\.(0|[1-9][0-9]{0,3})|1\.14\.7)", target) is not None,
            "unsupported_core", "Only stable sing-box 1.12.x and 1.14.7 are supported.")
    return dict(validate_policy(data), owner_label=data["owner_label"].strip(), label=data["label"].strip(),
                platform=data["platform"], core_version=target,
                endpoint_mode=validate_endpoint_mode(data.get("endpoint_mode", "default"), target))


class Store:
    def __init__(self, root, *, clock=time.time, monotonic=time.monotonic, boot_id=system_boot_id):
        self.root = private.directory(root)
        path = self.root / "state.sqlite3"
        # Fail before SQLite can follow a substituted auxiliary file.
        for suffix in ("", "-journal", "-wal", "-shm"):
            candidate = self.root / ("state.sqlite3" + suffix)
            if candidate.exists() or candidate.is_symlink():
                private.read(candidate, limit=0) if candidate.is_symlink() else self._check_file(candidate)
        require(path.exists(), "uninitialized", "Initialize private state first.")
        self.db = sqlite3.connect(path, timeout=3, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA synchronous=FULL")
        self.lock = threading.RLock()
        self.clock = clock
        self.monotonic = monotonic
        require(self.db.execute("PRAGMA user_version").fetchone()[0] == 1,
                "schema", "Unsupported private state schema.")
        self._clock_boot_id = boot_id()
        require(isinstance(self._clock_boot_id, str) and 1 <= len(self._clock_boot_id) <= 128,
                "clock", "Boot identity unavailable.", 503)
        self.now()

    @staticmethod
    def _check_file(path):
        import os
        import stat
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                "private_state", "Unsafe private database file.")

    @classmethod
    def initialize(cls, root, *, clock=time.time, monotonic=time.monotonic, boot_id=system_boot_id):
        root = private.directory(root, create=True)
        private.write_new(root / "state.sqlite3", "")
        token = secrets.token_urlsafe(32)
        db = sqlite3.connect(root / "state.sqlite3")
        try:
            db.executescript('''
                PRAGMA user_version=1;
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE devices (
                    id TEXT PRIMARY KEY, owner_label TEXT NOT NULL, label TEXT NOT NULL,
                    platform TEXT NOT NULL, core_version TEXT NOT NULL,
                    transport_id TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE,
                    disabled INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0,
                    used_bytes INTEGER NOT NULL DEFAULT 0, reserved_bytes INTEGER NOT NULL DEFAULT 0, quota_bytes INTEGER,
                    validity_seconds INTEGER, absolute_expiry REAL, activated_at REAL,
                    last_seen_at REAL, created_at REAL NOT NULL, revision INTEGER NOT NULL DEFAULT 0,
                    runtime_revision INTEGER, runtime_config_hash TEXT, lease_until REAL, current_epoch TEXT,
                    fault INTEGER NOT NULL DEFAULT 0, time_fault INTEGER NOT NULL DEFAULT 0,
                    accounting_uncertain INTEGER NOT NULL DEFAULT 0,
                    last_stop_reason TEXT, slot INTEGER UNIQUE);
                CREATE TABLE epochs (
                    id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
                    up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
                    started_at REAL NOT NULL, sampled_at REAL NOT NULL,
                    closed INTEGER NOT NULL DEFAULT 0, closed_at REAL, stop_reason TEXT,
                    uncertain INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE policy_audit (
                    id INTEGER PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
                    at REAL NOT NULL, action TEXT NOT NULL, measured_before INTEGER NOT NULL,
                    quota_before INTEGER, quota_after INTEGER,
                    reserved_before INTEGER NOT NULL, reserved_after INTEGER NOT NULL);
            ''')
            db.execute("BEGIN IMMEDIATE")
            wall, moment = clock_observation(clock, monotonic)
            db.executemany("INSERT INTO meta VALUES (?,?)",
                           [("admin_hash", digest(token)), ("clock", str(wall)),
                            ("clock_mono", str(moment)), ("clock_boot_id", boot_id())])
            db.commit()
            private.write_new(root / "admin.token", token + "\n")
        finally:
            db.close()
        return cls(root, clock=clock, monotonic=monotonic, boot_id=boot_id)

    def close(self):
        with self.lock:
            self.db.close()

    @contextlib.contextmanager
    def transaction(self):
        with self.lock:
            if self.db.in_transaction:
                # The outer owner commits or rolls back the complete operation.
                yield
                return
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def now(self):
        # The HTTP service, CLI and controller can use separate connections.
        # Serialize reading, measuring and publishing the entire observation.
        with self.transaction():
            saved = dict(self.db.execute("SELECT key,value FROM meta WHERE key IN "
                                         "('clock','clock_mono','clock_boot_id')"))
            wall, moment = clock_observation(self.clock, self.monotonic)
            previous_wall = float(saved["clock"]) if "clock" in saved else None
            previous_mono = float(saved["clock_mono"]) if "clock_mono" in saved else None
            require((previous_wall is None or math.isfinite(previous_wall))
                    and (previous_mono is None or math.isfinite(previous_mono)),
                    "clock", "Stored clock observation unavailable.", 503)
            comparable = (saved.get("clock_boot_id") == self._clock_boot_id and previous_wall is not None
                          and previous_mono is not None and moment >= previous_mono)
            if comparable:
                current = max(wall, previous_wall + (moment - previous_mono))
            else:
                # A different boot, or old state missing its boot/monotonic
                # metadata, has no comparable uptime. A forward wall reading
                # preserves the original deadlines. Unknown elapsed time holds
                # only policies that actually depend on a pre-existing deadline.
                current = wall if previous_wall is None else max(wall, previous_wall)
                self.db.execute("UPDATE devices SET lease_until=NULL,runtime_revision=NULL WHERE lease_until IS NOT NULL")
                if previous_wall is None or wall <= previous_wall:
                    self.db.execute("UPDATE devices SET fault=1,time_fault=1 WHERE revoked=0 AND "
                                    "((activated_at IS NOT NULL AND validity_seconds IS NOT NULL) "
                                    "OR absolute_expiry IS NOT NULL)")
            self.db.executemany("INSERT INTO meta(key,value) VALUES (?,?) "
                                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                                [("clock", str(current)), ("clock_mono", str(moment)),
                                 ("clock_boot_id", self._clock_boot_id)])
            return current

    def get(self, identity):
        row = self.db.execute("SELECT * FROM devices WHERE id=?", (identity,)).fetchone()
        require(row is not None, "not_found", "Device not found.", 404)
        return dict(row)

    @staticmethod
    def expiry(row):
        limits = [row["absolute_expiry"]]
        if row["activated_at"] is not None and row["validity_seconds"] is not None:
            limits.append(row["activated_at"] + row["validity_seconds"])
        return min(x for x in limits if x is not None) if any(x is not None for x in limits) else None

    @classmethod
    def policy(cls, row, now):
        if row["revoked"]:
            return "revoked"
        expiry = cls.expiry(row)
        if expiry is not None and now >= expiry:
            return "expired"
        if row["quota_bytes"] is not None and row["used_bytes"] + row["reserved_bytes"] >= row["quota_bytes"]:
            return "exhausted"
        return "disabled" if row["disabled"] else "active"

    def _epoch_totals(self, identity):
        # Do not use SQLite SUM: retained epochs can overflow across resets.
        # Bound Python arithmetic too; unsupported history yields no split.
        up = down = 0
        for sample in self.db.execute("SELECT up,down FROM epochs WHERE device_id=?", (identity,)):
            if not all(type(n) is int and 0 <= n <= MAX_BYTES for n in sample):
                return None
            up += sample[0]
            down += sample[1]
            if max(up, down) > MAX_HISTORY_BYTES:
                return None
        return up, down

    def _directional_usage(self, row):
        # Called inside the same transaction as the device/audit reads.
        used = row["used_bytes"]
        if used == 0:
            return 0, 0
        totals = self._epoch_totals(row["id"])
        if totals is None:
            return None, None
        reset = self.db.execute("SELECT id FROM policy_audit WHERE device_id=? AND action='reset_usage' "
                                "ORDER BY id DESC LIMIT 1", (row["id"],)).fetchone()
        if reset is not None:
            saved = self.db.execute("SELECT value FROM meta WHERE key=?",
                                    ("directional_baseline:" + row["id"],)).fetchone()
            baseline = None
            if saved is not None and len(saved[0]) <= 128:
                try:
                    baseline = json.loads(saved[0])
                except (ValueError, RecursionError):
                    pass
            if (isinstance(baseline, list) and len(baseline) == 3
                    and all(type(n) is int and 0 <= n <= MAX_HISTORY_BYTES for n in baseline)
                    and baseline[0] == reset[0]):
                totals = totals[0] - baseline[1], totals[1] - baseline[2]
        # Missing/mismatched legacy baselines can only use the full history if
        # it exactly reconciles. Never estimate a ratio or include held credit.
        if min(totals) >= 0 and sum(totals) == used:
            return totals
        return None, None

    @classmethod
    def _validity_status(cls, row, now):
        """Calendar validity, not accumulated connected/traffic seconds."""
        duration, activation, expiry = row["validity_seconds"], row["activated_at"], cls.expiry(row)
        if row["time_fault"]:
            return dict(validity_state="unknown", validity_elapsed_seconds=None,
                        validity_remaining_seconds=None)
        elapsed = None if duration is None else (
            0 if activation is None else math.floor(max(0, min(duration,
                min(now, expiry) - activation if expiry is not None else now - activation))))
        remaining = None if expiry is None else math.floor(max(0, expiry - now))
        if duration is not None and activation is None:
            remaining = duration if remaining is None else min(duration, remaining)
        state = ("expired" if expiry is not None and now >= expiry else
                 "awaiting_first_use" if duration is not None and activation is None else
                 "unlimited" if expiry is None else "running")
        return dict(validity_state=state, validity_elapsed_seconds=elapsed,
                    validity_remaining_seconds=remaining)

    def endpoint_mode(self, identity):
        # Delivery-only metadata. Existing Runtime releases retain their
        # schema, worker acknowledgement, identity and accounting contract.
        with self.lock:
            saved = self.db.execute("SELECT value FROM meta WHERE key=?",
                                    ("endpoint_mode_v1:" + identity,)).fetchone()
            if saved is None:
                return "default"
            return saved[0] if saved[0] == "direct_ip" else "unknown"

    def _set_endpoint_mode(self, identity, value):
        require(self.db.in_transaction)
        key = "endpoint_mode_v1:" + identity
        if value == "default":
            self.db.execute("DELETE FROM meta WHERE key=?", (key,))
        else:
            require(value == "direct_ip")
            self.db.execute("INSERT INTO meta(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (key, value))

    def _status(self, row, now):
        policy = self.policy(row, now)
        fresh = row["lease_until"] is not None and row["lease_until"] > now
        enforcement = "unavailable"
        if fresh and not row["fault"]:
            enforcement = "available" if row["runtime_revision"] == row["revision"] else "pending"
        result = {key: row[key] for key in ("id", "owner_label", "label", "platform", "core_version",
                  "used_bytes", "reserved_bytes", "quota_bytes", "validity_seconds", "last_stop_reason")}
        result["endpoint_mode"] = self.endpoint_mode(row["id"])
        result["accounting_uncertain"] = bool(row["accounting_uncertain"])
        result["time_uncertain"] = bool(row["time_fault"])
        result["upload_bytes"], result["download_bytes"] = self._directional_usage(row)
        result.update(status=policy, remaining_bytes=None if row["quota_bytes"] is None else max(0, row["quota_bytes"] - row["used_bytes"] - row["reserved_bytes"]),
                      expires_at=stamp(self.expiry(row)), absolute_expires_at=stamp(row["absolute_expiry"]), enforcement=enforcement,
                      online=bool(policy == "active" and enforcement == "available" and row["last_seen_at"] is not None and 0 <= now - row["last_seen_at"] < 10))
        result.update(self._validity_status(row, now), observed_at=stamp(now))
        result["activity_state"] = (
            "restricted" if policy != "active" else
            "unknown" if enforcement != "available" or row["time_fault"] else
            "recent_traffic" if result["online"] else
            "unknown" if row["accounting_uncertain"] else "no_recent_traffic")
        # A stock sing-box profile does not report phone TUN on/off state.
        result["tunnel_state"] = "unknown"
        for key in ("created_at", "activated_at", "last_seen_at"):
            result[key] = stamp(row[key])
        return result

    def status(self, identity):
        with self.transaction():
            return self._status(self.get(identity), self.now())

    def listing(self):
        with self.transaction():
            now = self.now()
            return [self._status(dict(row), now) for row in self.db.execute("SELECT * FROM devices ORDER BY created_at,id")]

    def authenticate(self, token, admin=False):
        require(isinstance(token, str) and TOKEN.fullmatch(token) is not None, "unauthorized", "Authentication required.", 401)
        hashed = digest(token)
        with self.lock:
            if admin:
                known = self.db.execute("SELECT value FROM meta WHERE key='admin_hash'").fetchone()[0]
                require(hmac.compare_digest(known, hashed), "unauthorized", "Authentication required.", 401)
                return None
            row = self.db.execute("SELECT id FROM devices WHERE token_hash=?", (hashed,)).fetchone()
            require(row is not None, "unauthorized", "Authentication required.", 401)
            return row[0]

    @staticmethod
    def _subscription_nonce_key(identity):
        return "subscription_nonce_v1:" + identity

    def _subscription_token(self, identity, nonce):
        """Derive a recoverable, independently scoped bearer from private root material.

        The high-entropy technical admin token is already needed for private
        recovery and hidden from the production public listener. Derive a
        separate purpose-specific HMAC key; never put the root key or a client
        bearer in SQLite. Public authentication still uses only the SHA-256
        digest. A missing/mismatched private root file must fail closed.
        """
        require(re.fullmatch(r"[a-f0-9]{32}", identity) is not None
                and type(nonce) is str and re.fullmatch(r"[a-f0-9]{64}", nonce) is not None,
                "subscription_key_unavailable", "Subscription recovery unavailable.", 503)
        try:
            root = private.read(self.root / "admin.token", limit=64).strip()
        except Error:
            raise Error("subscription_key_unavailable", "Subscription recovery unavailable.", 503) from None
        known = self.db.execute("SELECT value FROM meta WHERE key='admin_hash'").fetchone()
        require(TOKEN.fullmatch(root) is not None and known is not None
                and type(known[0]) is str and hmac.compare_digest(known[0], digest(root)),
                "subscription_key_unavailable", "Subscription recovery unavailable.", 503)
        recovery_key = hmac.new(root.encode("ascii"), b"ByNet/subscription-recovery-key/v1", hashlib.sha256).digest()
        material = b"ByNet/subscription-token/v1:" + bytes.fromhex(identity) + bytes.fromhex(nonce)
        return base64.urlsafe_b64encode(hmac.new(recovery_key, material, hashlib.sha256).digest()).decode("ascii").rstrip("=")

    def _issue_subscription(self, identity):
        require(self.db.in_transaction, "subscription_key_unavailable", "Subscription recovery unavailable.", 503)
        nonce = secrets.token_hex(32)
        token = self._subscription_token(identity, nonce)
        self.db.execute("INSERT INTO meta(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (self._subscription_nonce_key(identity), nonce))
        return token

    def recover_subscription(self, identity):
        with self.transaction():
            row = self.get(identity)
            require(not row["revoked"], "revoked", "Revocation is terminal.", 409)
            nonce = self.db.execute("SELECT value FROM meta WHERE key=?", (self._subscription_nonce_key(identity),)).fetchone()
            require(nonce is not None, "subscription_legacy",
                    "The original random token is not recoverable. Rotate it once to enable recovery.", 409)
            token = self._subscription_token(identity, nonce[0])
            require(hmac.compare_digest(digest(token), row["token_hash"]), "subscription_key_unavailable",
                    "Subscription recovery unavailable.", 503)
            return self._status(self.get(identity), self.now()), token

    def create(self, data):
        fields = validate_create(data)
        endpoint_mode = fields.pop("endpoint_mode")
        with self.transaction():
            slots = {r[0] for r in self.db.execute("SELECT slot FROM devices WHERE slot IS NOT NULL")}
            records = self.db.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            # A revoked slot is released only after its worker epoch is closed.
            # New slots always have a new UUID, so cached credentials stay dead.
            require(len(slots) < MAX_DEVICES and records < 1000, "capacity", "Device capacity reached.", 409)
            identity = secrets.token_hex(16)
            token = self._issue_subscription(identity)
            fields.update(id=identity, transport_id=str(uuid.uuid4()), token_hash=digest(token),
                          created_at=self.now(), slot=min(set(range(MAX_DEVICES)) - slots))
            self.db.execute("INSERT INTO devices (" + ",".join(fields) + ") VALUES (" + ",".join("?" for _ in fields) + ")", tuple(fields.values()))
            self._set_endpoint_mode(fields["id"], endpoint_mode)
            result = self._status(self.get(fields["id"]), fields["created_at"])
        return result, token

    def mutate(self, identity, action, data):
        require(isinstance(data, dict))
        require(action in ("enable", "disable", "revoke", "renew", "rotate-token", "endpoint-mode"), "not_found", "Route not found.", 404)
        token = None
        with self.transaction():
            row, now = self.get(identity), self.now()
            if action == "endpoint-mode":
                require(set(data) == {"endpoint_mode"})
                require(not row["revoked"], "revoked", "Revocation is terminal.", 409)
                mode = validate_endpoint_mode(data["endpoint_mode"], row["core_version"])
                self._set_endpoint_mode(identity, mode)
                # No revision increment, lease change, rotation or accounting
                # write: only the next client configuration download changes.
            elif action == "renew":
                require(set(data) <= {"quota_bytes", "validity_seconds", "expires_at", "reset_usage"} and bool(data))
                require(type(data.get("reset_usage", False)) is bool)
                require(not row["revoked"], "revoked", "Revocation is terminal.", 409)
                merged = {"quota_bytes": row["quota_bytes"], "validity_seconds": row["validity_seconds"], "expires_at": stamp(row["absolute_expiry"])}
                merged.update(data)
                values = validate_policy(merged)
                stopped = row["current_epoch"] is None and (row["lease_until"] or 0) <= now
                new_allowance = ("quota_bytes" in data and row["fault"] and row["accounting_uncertain"]
                                 and values["quota_bytes"] != row["quota_bytes"]
                                 and (values["quota_bytes"] is None or row["quota_bytes"] is None
                                      or values["quota_bytes"] > row["quota_bytes"]))
                if new_allowance:
                    require(stopped, "runtime_busy", "Stop and reconcile runtime before granting a new allowance.", 409)
                    values["fault"] = int(row["time_fault"])
                    self.db.execute("INSERT INTO policy_audit(device_id,at,action,measured_before,quota_before,quota_after,reserved_before,reserved_after) VALUES (?,?,?,?,?,?,?,?)",
                                    (identity, now, "new_allowance", row["used_bytes"], row["quota_bytes"], values["quota_bytes"], row["reserved_bytes"], row["reserved_bytes"]))
                # Never discard live counters: reset needs a stopped, reconciled epoch.
                if data.get("reset_usage"):
                    require(stopped,
                            "runtime_busy", "Stop and reconcile runtime before resetting usage.", 409)
                    values.update(used_bytes=0, reserved_bytes=0, fault=0, time_fault=0, accounting_uncertain=0)
                    audit = self.db.execute("INSERT INTO policy_audit(device_id,at,action,measured_before,quota_before,quota_after,reserved_before,reserved_after) VALUES (?,?,?,?,?,?,?,?)",
                                    (identity, now, "reset_usage", row["used_bytes"], row["quota_bytes"], values["quota_bytes"], row["reserved_bytes"], 0))
                    key = "directional_baseline:" + identity
                    totals = self._epoch_totals(identity)
                    self.db.execute("DELETE FROM meta WHERE key=?", (key,))
                    if totals is not None:
                        self.db.execute("INSERT INTO meta(key,value) VALUES (?,?)",
                                        (key, json.dumps([audit.lastrowid, *totals])))
                self.db.execute("UPDATE devices SET " + ",".join(k + "=?" for k in values) + ",revision=revision+1 WHERE id=?", (*values.values(), identity))
            else:
                require(not data)
                if action == "rotate-token":
                    require(not row["revoked"], "revoked", "Revocation is terminal.", 409)
                    token = self._issue_subscription(identity)
                    self.db.execute("UPDATE devices SET token_hash=? WHERE id=?", (digest(token), identity))
                elif action == "enable":
                    require(not row["revoked"], "revoked", "Revocation is terminal.", 409)
                    candidate = dict(row, disabled=0)
                    require(self.policy(candidate, now) == "active", "policy_denied", "Current policy does not permit access.", 409)
                    self.db.execute("UPDATE devices SET disabled=0,revision=revision+1 WHERE id=?", (identity,))
                else:
                    field = "revoked" if action == "revoke" else "disabled"
                    self.db.execute(f"UPDATE devices SET {field}=1,revision=revision+1 WHERE id=?", (identity,))
                    if action == "revoke":
                        self.db.execute("DELETE FROM meta WHERE key=?", (self._subscription_nonce_key(identity),))
                        if row["current_epoch"] is None:
                            self.db.execute("UPDATE devices SET slot=NULL WHERE id=?", (identity,))
            result = self._status(self.get(identity), now)
        return result, token

    def begin_epoch(self, identity, *, preflight=False):
        with self.transaction():
            now = self.now()
            row = self.get(identity)
            require(self.policy(row, now) == "active" and not row["fault"] and not row["time_fault"] and row["current_epoch"] is None,
                    "policy_denied", "Device cannot be admitted.", 409)
            epoch = secrets.token_hex(16)
            self.db.execute("INSERT INTO epochs (id,device_id,started_at,sampled_at) VALUES (?,?,?,?)", (epoch, identity, now, now))
            self.db.execute("UPDATE devices SET current_epoch=?,lease_until=NULL,runtime_revision=NULL WHERE id=?", (epoch, identity))
            if preflight:
                self.db.execute("INSERT INTO meta(key,value) VALUES (?,?)",
                                ("preflight:" + epoch, self._preflight_proof(self.get(identity), epoch, now)))
            return epoch, row

    @staticmethod
    def _preflight_proof(row, epoch, started):
        # Exact versioned snapshot: malformed, foreign or stale evidence fails closed.
        return json.dumps([1, epoch, row["id"], started,
                           *[row[key] for key in ("revision", "used_bytes", "reserved_bytes",
                                                 "activated_at", "last_seen_at")]], separators=(",", ":"))

    def _is_preflight(self, row, epoch):
        sample = self.db.execute("SELECT * FROM epochs WHERE id=? AND device_id=?",
                                 (epoch, row["id"])).fetchone()
        proof = self.db.execute("SELECT value FROM meta WHERE key=?", ("preflight:" + epoch,)).fetchone()
        return bool(sample and proof and not sample["closed"] and not sample["uncertain"]
                    and sample["closed_at"] is None and sample["stop_reason"] is None
                    and sample["up"] == sample["down"] == 0
                    and sample["sampled_at"] == sample["started_at"]
                    and row["current_epoch"] == epoch and row["lease_until"] is None
                    and row["runtime_revision"] is None
                    and proof[0] == self._preflight_proof(row, epoch, sample["started_at"]))

    @staticmethod
    def _untouched_proof(row, epoch, started):
        return json.dumps([1, "ingress-only", epoch, row["id"], started,
                           *[row[key] for key in ("slot", "revision", "used_bytes", "reserved_bytes",
                                                 "activated_at", "last_seen_at", "fault", "time_fault",
                                                 "accounting_uncertain")]], separators=(",", ":"))

    def _is_untouched(self, row, epoch):
        sample = self.db.execute("SELECT * FROM epochs WHERE id=? AND device_id=?",
                                 (epoch, row["id"])).fetchone()
        proof = self.db.execute("SELECT value FROM meta WHERE key=?", ("untouched:" + epoch,)).fetchone()
        return bool(sample and proof and row["current_epoch"] == epoch
                    and not row["fault"] and not row["time_fault"]
                    and type(row["slot"]) is int and 0 <= row["slot"] < MAX_DEVICES
                    and all(type(row[k]) is int and row[k] >= 0
                            for k in ("revision", "used_bytes", "reserved_bytes"))
                    and sample["closed"] == sample["uncertain"] == 0
                    and sample["closed_at"] is None and sample["stop_reason"] is None
                    and type(sample["up"]) is int and type(sample["down"]) is int
                    and sample["up"] == sample["down"] == 0
                    and type(sample["sampled_at"]) in (int, float) and type(sample["started_at"]) in (int, float)
                    and math.isfinite(sample["sampled_at"]) and math.isfinite(sample["started_at"])
                    and sample["sampled_at"] >= sample["started_at"]
                    and ((row["lease_until"] is None and row["runtime_revision"] is None)
                         or (type(row["lease_until"]) in (int, float) and math.isfinite(row["lease_until"])
                             and row["lease_until"] > sample["started_at"]
                             and row["runtime_revision"] == row["revision"]
                             and type(row["runtime_config_hash"]) is str
                             and re.fullmatch(r"[a-f0-9]{64}", row["runtime_config_hash"]) is not None))
                    and self.db.execute("SELECT COUNT(*) FROM epochs WHERE device_id=? AND closed=0",
                                        (row["id"],)).fetchone()[0] == 1
                    and not self.db.execute("SELECT 1 FROM meta WHERE key=?", ("preflight:" + epoch,)).fetchone()
                    and proof[0] == self._untouched_proof(row, epoch, sample["started_at"]))

    def invalidate_untouched(self, epoch):
        with self.transaction():
            self.db.execute("DELETE FROM meta WHERE key=?", ("untouched:" + epoch,))

    def expose_epoch(self, identity, epoch, *, gated=False):
        """Durably surrender never-launched evidence before attempting construction."""
        with self.lock:
            require(not self.db.in_transaction, "epoch", "Exposure requires its own commit.", 503)
            with self.transaction():
                require(self._is_preflight(self.get(identity), epoch),
                        "epoch", "Preflight evidence unavailable.", 503)
                if gated:
                    row = self.get(identity)
                    started = self.db.execute("SELECT started_at FROM epochs WHERE id=?", (epoch,)).fetchone()[0]
                    self.db.execute("INSERT INTO meta(key,value) VALUES (?,?)",
                                    ("untouched:" + epoch, self._untouched_proof(row, epoch, started)))
                self.db.execute("DELETE FROM meta WHERE key=?", ("preflight:" + epoch,))

    def account(self, identity, epoch, up, down, *, observed_at=None):
        try:
            self._account(identity, epoch, up, down, observed_at=observed_at)
        except BaseException:
            self.invalidate_untouched(epoch)
            raise

    def _account(self, identity, epoch, up, down, *, observed_at=None):
        require(all(type(x) is int and 0 <= x <= MAX_BYTES for x in (up, down)))
        require(observed_at is None or type(observed_at) in (int, float) and math.isfinite(observed_at))
        bad = False
        with self.transaction():
            self.db.execute("DELETE FROM meta WHERE key=?", ("preflight:" + epoch,))
            if up or down:
                self.invalidate_untouched(epoch)
            row, now = self.get(identity), self.now()
            previous = self.db.execute("SELECT * FROM epochs WHERE id=? AND device_id=?", (epoch, identity)).fetchone()
            if previous is None or previous["closed"] or row["current_epoch"] != epoch or up < previous["up"] or down < previous["down"]:
                self.invalidate_untouched(epoch)
                self.db.execute("UPDATE devices SET fault=1,accounting_uncertain=1,lease_until=NULL WHERE id=?", (identity,))
                bad = True
            else:
                change = up - previous["up"] + down - previous["down"]
                require(row["used_bytes"] + change <= 2 * MAX_BYTES, "counter_overflow", "Counter limit reached.", 503)
                activated = row["activated_at"]
                if change and activated is None:
                    # Traffic occurred after the prior verified sample. Use the early bound.
                    activated = previous["sampled_at"]
                self.db.execute("UPDATE devices SET used_bytes=used_bytes+?, activated_at=?,last_seen_at=? WHERE id=?",
                                (change, activated, now if change else row["last_seen_at"], identity))
                sampled = now if observed_at is None else min(now, max(previous["sampled_at"], observed_at))
                self.db.execute("UPDATE epochs SET up=?,down=?,sampled_at=? WHERE id=?", (up, down, sampled, epoch))
        if bad:
            raise unavailable()

    def close_epoch(self, identity, epoch, *, uncertain=False, reason="clean", block=None, gated=False):
        with self.transaction():
            require(reason in ("clean", "disabled", "revoked", "exhausted", "expired", "shutdown", "runtime_unavailable", "controller_lost", "preflight_denied"))
            self.now()  # Apply clock faults before accepting evidence.
            row = self.get(identity)
            require(row["current_epoch"] == epoch, "epoch", "Runtime epoch mismatch.", 503)
            if gated:
                uncertain = not self._is_untouched(row, epoch)
                if not uncertain:
                    block = False
            uncertain = uncertain or bool(row["fault"] and row["accounting_uncertain"])
            if block is None:
                block = uncertain
            block = block or uncertain and row["quota_bytes"] is not None
            if uncertain and row["validity_seconds"] is not None and row["activated_at"] is None:
                block = True
                self.db.execute("UPDATE devices SET time_fault=1 WHERE id=?", (identity,))
            if uncertain and row["quota_bytes"] is not None:
                # Unknown old headroom is never reusable credit. Reserve it
                # separately, preserving the measured lower bound verbatim.
                reserved = max(row["reserved_bytes"], row["quota_bytes"] - row["used_bytes"], 0)
                self.db.execute("UPDATE devices SET reserved_bytes=? WHERE id=?", (reserved, identity))
            self.db.execute("UPDATE epochs SET closed=1,closed_at=?,stop_reason=?,uncertain=? WHERE id=?", (self.now(), reason, int(uncertain), epoch))
            self.db.execute("UPDATE devices SET current_epoch=NULL,lease_until=NULL,runtime_revision=NULL,fault=MAX(fault,?),accounting_uncertain=MAX(accounting_uncertain,?),last_stop_reason=? WHERE id=?",
                            (int(block), int(uncertain), reason, identity))
            self.db.execute("DELETE FROM meta WHERE key=?", ("preflight:" + epoch,))
            self.invalidate_untouched(epoch)
            self.db.execute("UPDATE devices SET slot=NULL WHERE id=? AND revoked=1", (identity,))

    def acknowledge(self, identity, until, configuration=None):
        with self.transaction():
            row, now = self.get(identity), self.now()
            require(not row["fault"] and row["current_epoch"] is not None and self.policy(row, now) == "active"
                    and 0 < until - now <= 8, "policy_denied", "Device cannot be admitted.", 409)
            self.db.execute("DELETE FROM meta WHERE key=?", ("preflight:" + row["current_epoch"],))
            self.db.execute("UPDATE devices SET runtime_revision=revision,lease_until=?,runtime_config_hash=? WHERE id=?", (until, configuration, identity))

    def recover(self, *, gated=False):
        """Never signal persisted PIDs or invent a new epoch over unknown counters."""
        with self.transaction():
            now = self.now()  # Apply clock faults before deciding eligibility.
            rows = list(self.db.execute("SELECT * FROM devices WHERE current_epoch IS NOT NULL"))
            for row in rows:
                epoch = row["current_epoch"]
                preflight = self._is_preflight(row, epoch)
                untouched = gated and self._is_untouched(row, epoch)
                resumable = (row["quota_bytes"] is None and not row["fault"]
                             and not row["time_fault"]
                             and (row["validity_seconds"] is None or row["activated_at"] is not None))
                self.close_epoch(row["id"], epoch, uncertain=not (preflight or untouched),
                                 reason="preflight_denied" if preflight else "controller_lost",
                                 block=False if preflight or untouched else not resumable)
            # Orphans cannot supply evidence for a later epoch.
            self.db.execute("UPDATE epochs SET closed=1,closed_at=?,stop_reason='controller_lost',uncertain=1 WHERE closed=0", (now,))
            self.db.execute("DELETE FROM meta WHERE key GLOB 'preflight:*'")
            self.db.execute("DELETE FROM meta WHERE key GLOB 'untouched:*'")
            self.db.execute("UPDATE devices SET slot=NULL WHERE revoked=1")

    def runtime_rows(self):
        with self.transaction():
            self.now()
            return [dict(row) for row in self.db.execute("SELECT * FROM devices WHERE slot IS NOT NULL ORDER BY slot")]
