#!/usr/bin/env python3
"""Validate sanitized, operator-supplied Phase 01 evidence; never probes a network."""
import json
import sys
from pathlib import Path

STATUSES = frozenset(("PASS", "FAIL", "NOT_TESTED"))
TRANSPORTS = ("gateway_wireguard", "flint_amneziawg", "pi_alternative")
COMMON = ("backups_inspected", "restore_proven", "management_preserved", "existing_services_preserved")
LOCAL = ("authenticated_client", "ipv4_isolation", "ipv6_isolation", "dns_egress", "rollback_proven")
EXTERNAL = ("owner_connection", "carrier_connection", "two_way_audio", "two_way_video", "reconnection", "dns_routing", "home_lan_rejected")


class InvalidEvidence(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidEvidence("duplicate field")
        result[key] = value
    return result


def exact_object(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise InvalidEvidence("missing or unknown fields")


def statuses(value, keys):
    exact_object(value, keys)
    for key in keys:
        if not isinstance(value[key], str) or value[key] not in STATUSES:
            raise InvalidEvidence("invalid status")


def validate(data):
    exact_object(data, ("schema_version", "common", "transports"))
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise InvalidEvidence("invalid schema version")
    statuses(data["common"], COMMON)
    exact_object(data["transports"], TRANSPORTS)
    rows = [("local.common." + key, data["common"][key]) for key in COMMON]
    for transport in TRANSPORTS:
        evidence = data["transports"][transport]
        exact_object(evidence, ("local", "external"))
        statuses(evidence["local"], LOCAL)
        statuses(evidence["external"], EXTERNAL)
        for scope, keys in (("local", LOCAL), ("external", EXTERNAL)):
            rows.extend((scope + "." + transport + "." + key, evidence[scope][key]) for key in keys)
    return rows


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("Usage: python3 scripts/validate_evidence.py SANITIZED_EVIDENCE.json", file=sys.stderr)
        return 2
    try:
        # Limit accidental ingestion; evidence contains status labels only.
        with Path(argv[0]).open("rb") as source:
            raw = source.read(65537)
        if len(raw) > 65536:
            raise InvalidEvidence("file too large")
        data = json.loads(raw, object_pairs_hook=unique_object,
                          parse_constant=lambda _: (_ for _ in ()).throw(InvalidEvidence("invalid constant")))
        rows = validate(data)
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Never echo input, paths, parser errors, or arbitrary user-supplied fields.
        print("INVALID: evidence could not be validated", file=sys.stderr)
        return 2
    for label, status in rows:
        print(f"{label}: {status}")
    overall = "FAIL" if any(s == "FAIL" for _, s in rows) else (
        "NOT_TESTED" if any(s == "NOT_TESTED" for _, s in rows) else "PASS")
    print(f"overall: {overall}")
    return 0 if overall == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
