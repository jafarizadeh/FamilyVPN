#!/usr/bin/env python3
"""Validate sanitized, operator-supplied Phase 01 evidence; never probes a network."""
import json
import sys
from pathlib import Path

STATUSES = frozenset(("PASS", "FAIL", "NOT_TESTED"))
SCHEMA_VERSION = 2
MAX_INPUT_BYTES = 65536
EXIT_CODES = {"PASS": 0, "NOT_TESTED": 1, "FAIL": 3}
TRANSPORTS = ("gateway_wireguard", "flint_amneziawg", "pi_alternative")
PLATFORMS = ("ios", "android")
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
    if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise InvalidEvidence("invalid schema version")
    statuses(data["common"], COMMON)
    exact_object(data["transports"], TRANSPORTS)
    rows = [("common." + key, data["common"][key]) for key in COMMON]
    for transport in TRANSPORTS:
        evidence = data["transports"][transport]
        exact_object(evidence, ("local", "external"))
        statuses(evidence["local"], LOCAL)
        rows.extend(("local." + transport + "." + key, evidence["local"][key]) for key in LOCAL)
        exact_object(evidence["external"], PLATFORMS)
        for platform in PLATFORMS:
            statuses(evidence["external"][platform], EXTERNAL)
            rows.extend(("external." + transport + "." + platform + "." + key,
                         evidence["external"][platform][key]) for key in EXTERNAL)
    return rows


def aggregate(values):
    values = set(values)
    return "FAIL" if "FAIL" in values else "NOT_TESTED" if "NOT_TESTED" in values else "PASS"


def summarize(data):
    """Summarize validated evidence; a candidate needs both phone platforms."""
    common = aggregate(data["common"].values())
    summary = {}
    candidates = []
    for transport in TRANSPORTS:
        evidence = data["transports"][transport]
        local = aggregate([common, *evidence["local"].values()])
        phones = [evidence["external"][platform][key]
                  for platform in PLATFORMS for key in EXTERNAL]
        candidate = aggregate([local, *phones])
        summary["local_readiness." + transport] = local
        summary["candidate_readiness." + transport] = candidate
        candidates.append(candidate)
    summary["final_all_three"] = aggregate(candidates)
    return summary


def reject_constant(_):
    raise InvalidEvidence("invalid constant")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    gate = "final_all_three"
    if len(argv) == 3 and argv[1] == "--candidate" and argv[2] in TRANSPORTS:
        gate = "candidate_readiness." + argv[2]
    elif len(argv) != 1:
        print("Usage: python3 scripts/validate_evidence.py SANITIZED_EVIDENCE.json "
              "[--candidate TRANSPORT]", file=sys.stderr)
        return 2
    try:
        # Limit accidental ingestion; evidence contains status labels only.
        with Path(argv[0]).open("rb") as source:
            raw = source.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise InvalidEvidence("file too large")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
        rows = validate(data)
        summary = summarize(data)
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Never echo input, paths, parser errors, or arbitrary user-supplied fields.
        print("INVALID: evidence could not be validated", file=sys.stderr)
        return 2
    # Emit only allowlisted labels/statuses, after the whole document validates.
    for label, status in rows + list(summary.items()):
        print(f"{label}: {status}")
    print(f"gate: {gate}")
    print(f"result: {summary[gate]}")
    return EXIT_CODES[summary[gate]]


if __name__ == "__main__":
    sys.exit(main())
