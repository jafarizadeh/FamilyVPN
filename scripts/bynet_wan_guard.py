#!/usr/bin/env python3
"""Offline-only validation and deterministic nft transaction planning. No executor."""

import argparse
import ipaddress
import json
import re
import sys

TABLE = "bynet_wan_guard"
HISTORY_CAP = 64
MAX_INPUT_BYTES = 16384
MAX_AGE_MS = 10000
MAX_LEASE_MS = 5000
DEPLOYMENT_LEASE_MS = 180000
DEPLOYMENT_REFRESH_MS = 60000
MAX_CLOCK = 2**53 - 1


class ValidationError(ValueError):
    """Invalid trusted inputs: no safe replacement transaction can be planned."""


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValidationError("invalid integer")
    return value


def _public_ipv4(value):
    if not isinstance(value, str) or len(value) > 15:
        raise ValidationError("invalid address")
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ValidationError("invalid address") from None
    if (str(address) != value or not address.is_global or address.is_multicast
            or address.is_reserved or address.is_loopback or address.is_link_local
            or address.is_unspecified):
        raise ValidationError("non-global address")
    return value


def _hostname(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        raise ValidationError("invalid hostname")
    labels = value.split(".")
    if len(labels) < 2 or any(not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValidationError("invalid hostname")
    return value


def _trusted_inputs(request):
    keys = {"mode", "uid", "interface", "hostname", "initial_home", "history",
            "history_exhausted", "now_ms", "reflectors", "resolvers"}
    if type(request) is not dict or set(request) != keys:
        raise ValidationError("invalid request fields")
    if request["mode"] not in ("initial", "update"):
        raise ValidationError("invalid mode")
    _integer(request["uid"], 1, 2**32 - 2)
    interface = request["interface"]
    if (not isinstance(interface, str) or interface == "lo"
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", interface)):
        raise ValidationError("invalid interface")
    _hostname(request["hostname"])
    initial = _public_ipv4(request["initial_home"])
    _integer(request["now_ms"], 0, MAX_CLOCK)
    if type(request["history_exhausted"]) is not bool:
        raise ValidationError("invalid exhaustion state")
    history = request["history"]
    if type(history) is not list or len(history) > HISTORY_CAP:
        raise ValidationError("invalid history")
    previous = {_public_ipv4(value) for value in history}
    if len(previous) != len(history):
        raise ValidationError("duplicate history")
    if request["mode"] == "update" and initial not in previous:
        raise ValidationError("incomplete history")
    previous.add(initial)
    if len(previous) > HISTORY_CAP:
        raise ValidationError("history capacity")
    return previous


def _observations(request):
    """Return usable proof and public addresses, even from rejected receipts."""
    addresses, times, seen = [], [], set()
    candidates = set()
    reasons = set()
    for kind in ("reflectors", "resolvers"):
        records = request[kind]
        if type(records) is not list or len(records) != 2:
            reasons.add("malformed_proof")
        # Bound work even for direct library callers, without trusting a receipt.
        if type(records) is not list:
            continue
        for record in records[:4]:
            if type(record) is not dict:
                reasons.add("malformed_proof")
                continue
            raw = ([record.get("address")] if kind == "reflectors"
                   else record.get("answers"))
            valid = []
            if type(raw) is list:
                for value in raw[:HISTORY_CAP + 1]:
                    try:
                        address = _public_ipv4(value)
                        candidates.add(address)
                        valid.append(address)
                    except ValidationError:
                        reasons.add("malformed_proof")
            expected = ({"source", "address", "observed_ms"} if kind == "reflectors"
                        else {"source", "answers", "ad", "qname", "qtype", "observed_ms"})
            source = record.get("source")
            if (set(record) != expected or not isinstance(source, str)
                    or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", source)):
                reasons.add("malformed_proof")
            elif source in seen:
                reasons.add("non_independent_sources")
            else:
                seen.add(source)
            if type(raw) is not list or len(raw) != 1 or len(valid) != 1:
                reasons.add("non_singleton_address")
            else:
                addresses.append(valid[0])
            if kind == "resolvers" and (record.get("ad") is not True
                    or record.get("qname") != request["hostname"]
                    or record.get("qtype") != "A"):
                reasons.add("unvalidated_dns")
            try:
                observed = _integer(record.get("observed_ms"), 0, MAX_CLOCK)
                age = request["now_ms"] - observed
                if age < 0:
                    reasons.add("future_proof")
                elif age >= MAX_AGE_MS:
                    reasons.add("stale_proof")
                times.append(observed)
            except ValidationError:
                reasons.add("malformed_proof")
    if len(addresses) != 4 or len(set(addresses)) != 1:
        reasons.add("no_consensus")
    return candidates, times, reasons


def _render(request, denied, lease_ms):
    prefix = f"inet {TABLE}"
    interface = request["interface"]  # Restricted ASCII; never shell interpolated.
    lines = []
    if request["mode"] == "initial":
        # create (not add) must fail when an installation already exists.
        lines += [f"create table {prefix}",
                  f"add set {prefix} denied {{ type ipv4_addr; size {HISTORY_CAP}; }}",
                  f"add set {prefix} ready {{ type ifname; flags timeout; size 1; }}",
                  f"add chain {prefix} output {{ type filter hook output priority 10; policy accept; }}",
                  f"add chain {prefix} guarded",
                  f'add rule {prefix} output meta nfproto ipv4 meta skuid {request["uid"]} oifname "{interface}" jump guarded',
                  f"add rule {prefix} guarded ip daddr @denied drop",
                  f"add rule {prefix} guarded oifname @ready return",
                  f"add rule {prefix} guarded drop"]
    else:
        # Only the two owned sets change; the installed UID/interface stay fixed.
        lines += [f"flush set {prefix} ready", f"flush set {prefix} denied"]
    lines.append(f"add element {prefix} denied {{ {', '.join(denied)} }}")
    if lease_ms:
        lines.append(f'add element {prefix} ready {{ "{interface}" timeout {lease_ms}ms }}')
    return "\n".join(lines) + "\n"


def validate_policy(policy):
    """Explicit operator attestation, not a check of the external isolation."""
    if policy is None:
        return
    if (type(policy) is not dict or set(policy) != {
            "ucg_isolation_separately_verified_primary", "lease_ms", "refresh_ms"}
            or policy["ucg_isolation_separately_verified_primary"] is not True
            or type(policy["lease_ms"]) is not int
            or not MAX_LEASE_MS <= policy["lease_ms"] <= DEPLOYMENT_LEASE_MS
            or type(policy["refresh_ms"]) is not int
            or policy["refresh_ms"] != DEPLOYMENT_REFRESH_MS):
        raise ValidationError("invalid deployment policy")


def plan(request, *, deployment_policy=None):
    """Pure planner. History/scope/clock/provenance are trusted caller inputs.

    Invalid trusted inputs raise ValidationError; invalid proof plans a closed
    gate. The returned batch and next_history contain addresses, not log data.
    """
    validate_policy(deployment_policy)
    previous = _trusted_inputs(request)
    candidates, times, reasons = _observations(request)
    denied = previous | candidates
    exhausted = request["history_exhausted"]
    if len(denied) > HISTORY_CAP:
        exhausted = True
        denied = previous  # Never evict history to make room or grant a lease.
    if exhausted:
        reasons.add("history_capacity")
    lease_ms = 0 if reasons else min(
        MAX_LEASE_MS, MAX_AGE_MS - (request["now_ms"] - min(times)))
    if not reasons and deployment_policy is not None:
        # Freshness remains strictly <10s; the separate kernel lease is bounded
        # by the oldest sample, never by the time of refresh/application.
        lease_ms = min(deployment_policy["lease_ms"],
                       min(times) + deployment_policy["lease_ms"] - request["now_ms"])
    ordered = sorted(denied, key=ipaddress.IPv4Address)
    return {"schema": 1, "mode": request["mode"], "offline_only": True,
            "ready": bool(lease_ms), "lease_ms": lease_ms,
            "valid_until_ms": request["now_ms"] + lease_ms,
            "reasons": sorted(reasons), "history_count": len(ordered),
            "next_history_exhausted": exhausted,
            "next_history": ordered, "batch": _render(request, ordered, lease_ms)}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("duplicate JSON field")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--render", action="store_true",
                        help="include address-bearing batch/history; synthetic fixtures only")
    args = parser.parse_args(argv)
    try:
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise ValidationError("oversized input")
        request = json.loads(data, object_pairs_hook=_unique_object)
        result = plan(request)
        if not args.render:
            result = {key: value for key, value in result.items()
                      if key not in ("batch", "next_history")}
        print(json.dumps({"ok": True, **result}, sort_keys=True))
        return 0 if result["ready"] else 2
    except (ValidationError, ValueError, TypeError, RecursionError):
        # Never echo supplied values or exception text.
        print(json.dumps({"ok": False, "error": "invalid_input", "batch": None}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
