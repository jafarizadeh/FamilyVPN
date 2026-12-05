#!/usr/bin/env python3
"""OFFLINE adapter foundations. CLI modes are intentionally non-operational.

No subprocess, socket, identity lookup, boot inspection, or kernel access.
The caller supplies synthetic snapshots, boot IDs and monotonic clock values.
"""

import argparse
from copy import deepcopy
import fcntl
import json
import os
import re
import stat
import sys
import uuid

try:
    from scripts import bynet_wan_guard as guard
    from scripts import bynet_wan_observer as observer
except ModuleNotFoundError:  # Direct CLI invocation from scripts/.
    import bynet_wan_guard as guard
    import bynet_wan_observer as observer

MAX_BYTES = 32768
NFT_PATH = "/usr/sbin/nft"  # Future executor contract; never invoked here.
EXECUTION_LIMIT_MS = 1000
DEADLINE_MARGIN_MS = 1500
CLOSE_BATCH = f"flush set inet {guard.TABLE} ready\n"


class BoundaryError(ValueError):
    """Fixed-message failure, safe to classify without logging input."""


def require(condition):
    if not condition:
        raise BoundaryError("invalid offline boundary input")


def decode(raw):
    require(type(raw) is bytes and len(raw) <= MAX_BYTES)
    try:
        return json.loads(raw, object_pairs_hook=guard._unique_object,
                          parse_constant=lambda _: require(False))
    except (ValueError, UnicodeError, RecursionError):
        raise BoundaryError("invalid private document") from None


def encode(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     allow_nan=False).encode() + b"\n"
    require(len(raw) <= MAX_BYTES)
    return raw


def config(value):
    require(type(value) is dict and set(value) == {
        "uid", "interface", "hostname", "initial_home", "source_bind", "policy"})
    result = deepcopy(value)
    observer._ipv4(result["source_bind"], public=False)
    guard.validate_policy(result["policy"])
    guard.plan(request(result, [result["initial_home"]], False, 0, {}))
    return result


def request(cfg, history, exhausted, now, proof):
    return dict(mode="update", uid=cfg["uid"], interface=cfg["interface"],
                hostname=cfg["hostname"], initial_home=cfg["initial_home"],
                history=history, history_exhausted=exhausted, now_ms=now,
                reflectors=proof.get("reflectors", []),
                resolvers=proof.get("resolvers", []))


def boot_id(value):
    require(type(value) is str and bool(re.fullmatch(
        r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value)))
    return value


def initialize_state(cfg, boot, now, previous=None):
    """Prepare boot state; preserve history/exhaustion even across reboot.

    This is not kernel initialization. Persist only while exclusively locked,
    after checking/reconciling the owned table closed in a future executor.
    Missing state must never silently replace previously provisioned state.
    """
    cfg = config(cfg)
    boot_id(boot)
    guard._integer(now, 0, guard.MAX_CLOCK)
    if previous is not None:
        validate_state(previous, cfg)
        if previous["boot"] == boot:
            require(now >= previous["watermark_ms"])
    return dict(schema=1, config=cfg, boot=boot, watermark_ms=now,
                history=deepcopy(previous["history"] if previous else [cfg["initial_home"]]),
                exhausted=previous["exhausted"] if previous else False)


def validate_state(state, cfg):
    require(type(state) is dict and set(state) == {
        "schema", "config", "boot", "watermark_ms", "history", "exhausted"})
    require(type(state["schema"]) is int and state["schema"] == 1)
    require(encode(state["config"]) == encode(config(cfg)))
    boot_id(state["boot"])
    guard.plan(request(cfg, state["history"], state["exhausted"],
                       state["watermark_ms"], {}))


def receipt(cfg, boot, proof):
    """Envelope for an independently collected, single bounded observation.

    Future observe wiring must use the existing HTTPSIPv4Transport exclusively.
    This pure function performs no collection and does not authenticate a writer.
    """
    value = dict(schema=1, config=config(cfg), boot=boot_id(boot), proof=deepcopy(proof))
    encode(value)
    return value


def consume(state, envelope, *, cfg, boot, now):
    """Pure one-time transition. Persist returned state BEFORE any application.

    A watermark consumes all earlier observations, even failed consensus. File
    ownership authenticates provenance in the future service, not this function.
    The returned plan is an offline draft, never authorization to execute it.
    """
    validate_state(state, cfg)
    encode(envelope)  # Bound direct callers as well as future receipt-file reads.
    boot_id(boot)
    guard._integer(now, 0, guard.MAX_CLOCK)
    require(state["boot"] == boot and now >= state["watermark_ms"])
    require(type(envelope) is dict and set(envelope) == {"schema", "config", "boot", "proof"})
    require(type(envelope["schema"]) is int and envelope["schema"] == 1)
    require(envelope["boot"] == boot and encode(envelope["config"]) == encode(cfg))
    proof = envelope["proof"]
    require(type(proof) is dict and set(proof) == {"now_ms", "reflectors", "resolvers"})
    stamp = guard._integer(proof["now_ms"], 0, guard.MAX_CLOCK)
    require(state["watermark_ms"] < stamp <= now)
    for key in ("reflectors", "resolvers"):
        require(type(proof[key]) is list and len(proof[key]) == 2)
        expected = [r[0] for r in (observer.REFLECTORS if key == "reflectors" else observer.RESOLVERS)]
        for record, source in zip(proof[key], expected):
            require(type(record) is dict and record.get("source") == source)
            sampled = record.get("observed_ms")
            # Failed observer slots may be null; planner will close the gate.
            if sampled is not None:
                guard._integer(sampled, 0, guard.MAX_CLOCK)
                require(state["watermark_ms"] < sampled <= stamp)
    candidate = guard.plan(request(cfg, state["history"], state["exhausted"], now, proof),
                           deployment_policy=cfg["policy"])
    updated = deepcopy(state)
    updated.update(watermark_ms=now, history=candidate["next_history"],
                   exhausted=candidate["next_history_exhausted"])
    return updated, candidate


def issuance_plan(cfg, state, proof, now):
    """Replan after durable persistence/verification; reserve bounded apply time.

    Future executor MUST ensure kernel commit within EXECUTION_LIMIT_MS, verify
    immediately afterward, and close on any error. This draft cannot ensure that.
    """
    validate_state(state, cfg)
    require(type(now) is int and now >= state["watermark_ms"])
    plan = guard.plan(request(cfg, state["history"], state["exhausted"], now, proof),
                      deployment_policy=cfg["policy"])
    samples = [r["observed_ms"] for k in ("reflectors", "resolvers") for r in proof.get(k, [])]
    if plan["ready"]:
        # Also leave <10s freshness at actual kernel issuance, not just planning.
        if (min(samples) + guard.MAX_AGE_MS <= now + DEADLINE_MARGIN_MS
                or plan["lease_ms"] <= DEADLINE_MARGIN_MS):
            plan = guard.plan(request(cfg, state["history"], state["exhausted"], now, {}),
                              deployment_policy=cfg["policy"])
        else:
            plan["lease_ms"] -= DEADLINE_MARGIN_MS
            plan["batch"] = guard._render(request(cfg, state["history"], state["exhausted"], now, proof),
                                           plan["next_history"], plan["lease_ms"])
    return plan


def expected_structure(cfg):
    """Strict candidate nft JSON dialect; no live kernel fixture claimed."""
    cfg = config(cfg)
    base = dict(family="inet", table=guard.TABLE)
    def match(left, right):
        return {"match": {"op": "==", "left": left, "right": right}}
    return [
        {"table": dict(family="inet", name=guard.TABLE)},
        {"set": dict(base, name="denied", type="ipv4_addr", size=guard.HISTORY_CAP)},
        {"set": dict(base, name="ready", type="ifname", flags=["timeout"], size=1)},
        {"chain": dict(base, name="output", type="filter", hook="output", prio=10, policy="accept")},
        {"chain": dict(base, name="guarded")},
        {"rule": dict(base, chain="output", expr=[
            match({"meta": {"key": "nfproto"}}, "ipv4"),
            match({"meta": {"key": "skuid"}}, cfg["uid"]),
            match({"meta": {"key": "oifname"}}, cfg["interface"]),
            {"jump": {"target": "guarded"}}])},
        {"rule": dict(base, chain="guarded", expr=[
            match({"payload": {"protocol": "ip", "field": "daddr"}}, "@denied"), {"drop": None}])},
        {"rule": dict(base, chain="guarded", expr=[
            match({"meta": {"key": "oifname"}}, "@ready"), {"return": None}])},
        {"rule": dict(base, chain="guarded", expr=[{"drop": None}])}]


def verify_snapshot(raw, cfg, history, *, closed=False, remaining_ms=None):
    """Exact owned-table verification, including dynamic membership.

    Accept declaration ordering differences, preserve per-chain rule ordering.
    Only top-level numeric handles and bounded metainfo are ignored. Other tables,
    objects, rules, expressions, flags or unknown JSON fields are rejected.
    """
    try:
        guard.plan(request(config(cfg), history, False, 0, {}))
        value = decode(raw)
        require(type(value) is dict and set(value) == {"nftables"})
        require(type(value["nftables"]) is list and len(value["nftables"]) <= 10)
        objects, elements = [], {}
        meta_seen = False
        for entry in value["nftables"]:
            require(type(entry) is dict and len(entry) == 1)
            kind, body = next(iter(entry.items()))
            require(type(body) is dict)
            if kind == "metainfo":
                require(not meta_seen and set(body) == {"version", "release_name", "json_schema_version"})
                require(type(body["json_schema_version"]) is int and body["json_schema_version"] == 1)
                require(all(type(body[k]) is str and len(body[k]) <= 128 for k in ("version", "release_name")))
                meta_seen = True
                continue
            body = deepcopy(body)
            if "handle" in body:
                guard._integer(body.pop("handle"), 0, guard.MAX_CLOCK)
            if kind == "set":
                name = body.get("name")
                require(name in ("denied", "ready") and name not in elements)
                elements[name] = body.pop("elem", [])
            objects.append({kind: body})
        expected = expected_structure(cfg)
        # JSON serialization distinguishes true/1 and 10.0/10 unlike dict equality.
        declarations = lambda items: sorted(encode(e) for e in items if "rule" not in e)
        rules = lambda items, chain: [encode(e) for e in items if "rule" in e and e["rule"].get("chain") == chain]
        require(declarations(objects) == declarations(expected))
        require(sum("rule" in e for e in objects) == 4)
        for chain in ("output", "guarded"):
            require(rules(objects, chain) == rules(expected, chain))
        denied = elements["denied"]
        require(type(denied) is list and all(type(a) is str for a in denied))
        require(len(denied) == len(set(denied)) and set(denied) == set(history))
        for address in denied:
            guard._public_ipv4(address)
        ready = elements["ready"]
        require(type(ready) is list and len(ready) <= 1)
        if closed:
            require(ready == [])
        if ready:
            require(type(remaining_ms) is int and 0 < remaining_ms <= guard.DEPLOYMENT_LEASE_MS)
            require(type(ready[0]) is dict and set(ready[0]) == {"elem"})
            element = ready[0]["elem"]
            require(type(element) is dict and set(element) == {"val", "timeout", "expires"})
            require(element["val"] == cfg["interface"])
            # nft 1.1.3 JSON expresses element timeouts in whole seconds.
            # A zero-second display may be an element about to expire, and
            # is accepted only for structural verification, not readiness.
            guard._integer(element["timeout"], 1, guard.DEPLOYMENT_LEASE_MS // 1000)
            guard._integer(element["expires"], 0, min(remaining_ms // 1000, element["timeout"]))
        return True
    except (ValueError, TypeError, KeyError, RecursionError):
        return False


class PrivateStore:
    """Existing root-owned 0700 directory; pinned dirfd, no symlink traversal.

    One context holds an exclusive directory lock through read/consume/write.
    State and config files are root-owned 0600 regular files with one hard link.
    Only local synthetic temporary directories are used by tests.
    """

    def __init__(self, path):
        self.path, self.fd = os.fspath(path), None

    def __enter__(self):
        require(os.path.isabs(self.path))
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        try:
            parts = self.path.split("/")[1:]
            require(all(p not in ("", ".", "..") for p in parts))
            for part in parts:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = nxt
            info = os.fstat(fd)
            require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.fd = fd
            return self
        except BaseException:
            os.close(fd)
            raise

    def __exit__(self, *exc):
        os.close(self.fd)
        self.fd = None

    def _name(self, name):
        require(self.fd is not None and name in ("config.json", "state.json"))

    @staticmethod
    def _check(info):
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= MAX_BYTES)

    def read(self, name):
        self._name(name)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        with os.fdopen(fd, "rb") as stream:
            self._check(os.fstat(stream.fileno()))
            return decode(stream.read(MAX_BYTES + 1))

    def write_state(self, value):
        self._name("state.json")
        raw = encode(value)
        try:
            self._check(os.stat("state.json", dir_fd=self.fd, follow_symlinks=False))
        except FileNotFoundError:
            pass  # Only explicit first initialization may create missing state.
        name = ".state-" + uuid.uuid4().hex
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                self._check(os.fstat(stream.fileno()))
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, "state.json", src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            try:
                os.unlink(name, dir_fd=self.fd)
            except FileNotFoundError:
                pass

    def consume_receipt(self, envelope, *, cfg, boot, now):
        updated, draft = consume(self.read("state.json"), envelope, cfg=cfg, boot=boot, now=now)
        self.write_state(updated)
        return draft


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("observe", "initialize", "refresh", "close"))
    parser.parse_args(argv)
    print(json.dumps({"ok": False, "offline_only": True,
                      "error": "live_service_boundary_not_implemented"}))
    return 2


if __name__ == "__main__":
    sys.exit(main())
