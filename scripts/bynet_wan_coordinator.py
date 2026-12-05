"""Offline transaction model: injected callbacks only; no executable CLI."""

from copy import deepcopy
from dataclasses import dataclass

from scripts import bynet_wan_guard as guard


@dataclass(frozen=True, repr=False)
class Scope:
    uid: int
    interface: str
    hostname: str
    initial_home: str


@dataclass(frozen=True, repr=False)
class History:
    addresses: tuple
    exhausted: bool = False


class Coordinator:
    """Single-owner, serialized model. Callbacks are trusted, never executors here.

    verify(scope, schema, mode) checks absence for initial, exact ownership and
    schema for update. persist(scope, history) acknowledges durable storage.
    apply(scope, batch, deadline_ms) acknowledges atomic application; a permit
    must expire by deadline_ms (None means closed). Only literal True succeeds.
    observe(scope) supplies a fresh observer-shaped receipt in the clock domain.
    """

    def __init__(self, scope, history, *, observe, clock, persist, verify, apply,
                 deployment_policy=None):
        if (type(scope) is not Scope or type(history) is not History
                or type(history.addresses) is not tuple):
            raise ValueError("invalid trusted state")
        self._scope, self._history = scope, history
        guard.validate_policy(deployment_policy)
        self._deployment_policy = deepcopy(deployment_policy)
        self._observe, self._clock = observe, clock
        self._persist, self._verify, self._apply = persist, verify, apply
        self._last = self._receipt = -1
        self._active = self._fault = self._busy = False
        try:
            self._plan("update", 0, {})  # Validate complete trusted history.
        except Exception:
            raise ValueError("invalid trusted state") from None

    def _tick(self):
        now = self._clock()
        if type(now) is not int or not self._last <= now <= guard.MAX_CLOCK or now < 0:
            raise ValueError("invalid clock")
        self._last = now
        return now

    def _plan(self, mode, now, proof):
        s = self._scope
        return guard.plan(dict(mode=mode, uid=s.uid, interface=s.interface,
                               hostname=s.hostname, initial_home=s.initial_home,
                               history=list(self._history.addresses),
                               history_exhausted=self._history.exhausted, now_ms=now,
                               reflectors=proof.get("reflectors", []),
                               resolvers=proof.get("resolvers", [])),
                          deployment_policy=self._deployment_policy)

    def _verify_mode(self, mode):
        if self._verify(self._scope, 1, mode) is not True:
            raise ValueError("scope or schema mismatch")

    def _close(self):
        # Never clear denied history, recreate a table, or touch another table.
        try:
            self._verify_mode("update")
            return self._apply(self._scope,
                               f"flush set inet {guard.TABLE} ready\n", None) is True
        except Exception:
            return False

    def _failed(self):
        self._fault = True
        closed = self._close()
        return dict(status="fault", ready=False, lease_ms=0, closed=closed)

    def _commit(self, mode, proof, permitted):
        candidate = self._plan(mode, self._tick(), proof)
        # Advance memory before persistence: never forget discoveries on failure.
        self._history = History(tuple(candidate["next_history"]),
                                candidate["next_history_exhausted"])
        if self._persist(self._scope, self._history) is not True:
            raise ValueError("persistence failed")
        self._verify_mode(mode)
        # Persistence/verification can take time. No callback between replan/apply.
        final = self._plan(mode, self._tick(), proof if permitted else {})
        deadline = final["valid_until_ms"] if final["ready"] else None
        if self._apply(self._scope, final["batch"], deadline) is not True:
            raise ValueError("application failed")
        finished = self._tick()
        if deadline is not None and finished >= deadline:
            raise ValueError("application expired")
        return dict(status="applied", ready=final["ready"],
                    lease_ms=final["lease_ms"], closed=not final["ready"])

    def initialize_closed(self, *, existing=False):
        """Create an absent table closed, or reconcile a verified existing table."""
        if self._busy:
            raise ValueError("reentrant operation")
        self._busy = True
        try:
            if self._active or self._fault or type(existing) is not bool:
                raise ValueError("invalid initialization")
            mode = "update" if existing else "initial"
            self._verify_mode(mode)
            result = self._commit(mode, {}, False)
            self._receipt = self._last
            self._active = True
            return result
        except Exception:
            return self._failed()
        finally:
            self._busy = False

    def refresh(self):
        """Acquire once, retain discoveries, persist, replan and atomically apply."""
        if self._busy:
            raise ValueError("reentrant operation")
        self._busy = True
        try:
            if not self._active or self._fault:
                raise ValueError("coordinator unavailable")
            self._verify_mode("update")
            start = self._tick()
            proof = deepcopy(self._observe(self._scope))
            now = self._tick()
            if type(proof) is not dict:
                proof = {}
            stamp = proof.get("now_ms")
            fresh = (set(proof) == {"now_ms", "reflectors", "resolvers"}
                     and type(stamp) is int and start <= stamp <= now
                     and stamp > self._receipt)
            for kind in ("reflectors", "resolvers"):
                records = proof.get(kind)
                if type(records) is not list or len(records) != 2:
                    fresh = False
                    continue
                for record in records:
                    sampled = record.get("observed_ms") if type(record) is dict else None
                    if (type(sampled) is not int or type(stamp) is not int
                            or not max(start, self._receipt + 1) <= sampled <= stamp):
                        fresh = False
            self._receipt = now
            return self._commit("update", proof, fresh)
        except Exception:
            return self._failed()
        finally:
            self._busy = False
