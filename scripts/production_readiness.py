#!/usr/bin/env python3
"""Offline status-only release gate; no probes, configuration, or deployment."""

import json
import sys
from pathlib import Path


SCHEMA_VERSION = 1
MAX_INPUT_BYTES = 65536
STATUSES = frozenset(("PASS", "FAIL", "NOT_TESTED"))
EXIT_CODES = {"PASS": 0, "NOT_TESTED": 1, "FAIL": 3}
CLIENT_FIELDS = (
    "intended_carrier_connection",
    "dns_ipv4_ipv6_leak_tests",
    "tunnel_failure_no_fallback",
    "home_access_rejected",
    "two_way_audio",
    "two_way_video",
    "reconnection",
    "stability_and_latency",
)
FIELDS = {
    "common": (
        "evidence_current",
        "backups_and_rollback",
        "management_and_existing_services_preserved",
        "dedicated_service_identity",
        "independent_ipv4_containment",
        "independent_ipv6_containment",
        "home_public_dnat_hairpin_containment",
        "wan_change_containment",
        "guarded_start_and_stop",
        "controlled_negative_tests",
    ),
    "pilot": (
        "bounded_runtime_and_cleanup",
        "no_boot_or_auto_restart",
        "restricted_ingress",
        "source_and_wan_freshness",
        "verified_tls_and_device_auth",
    ),
    "persistent": (
        "operator_controlled_stable_hostname",
        "dns_matches_verified_wan",
        "wan_change_reconciliation",
        "trusted_tls_issuance",
        "trusted_tls_renewal",
        "tls_failure_rejection",
        "containment_failure_recovery",
        "guarded_boot_recovery",
        "per_device_authentication",
        "per_device_revocation",
        "external_positive_without_source_allowlist",
        "external_negative_without_source_allowlist",
        "reference_client_leak_tests",
        "maintenance_and_recovery",
    ),
    "ios": CLIENT_FIELDS,
    "android": CLIENT_FIELDS,
}
GATES = {
    "bounded_external_pilot": ("common", "pilot"),
    "public_persistent_service": ("common", "persistent"),
    "full_family_acceptance": ("common", "persistent", "ios", "android"),
}
DEFAULT_GATE = "full_family_acceptance"
USAGE = (
    "Usage: python3 scripts/production_readiness.py SANITIZED_EVIDENCE.json "
    "[--gate bounded_external_pilot|public_persistent_service|full_family_acceptance]"
)
INVALID = "INVALID: evidence could not be validated"


class InvalidEvidence(ValueError):
    """Input does not match the status-only schema."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidEvidence("duplicate field")
        result[key] = value
    return result


def reject_constant(_):
    raise InvalidEvidence("invalid constant")


def exact_object(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise InvalidEvidence("missing or extra fields")


def validate(data):
    exact_object(data, ("schema_version", *FIELDS))
    if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise InvalidEvidence("invalid schema version")
    for group, fields in FIELDS.items():
        exact_object(data[group], fields)
        for field in fields:
            status = data[group][field]
            if not isinstance(status, str) or status not in STATUSES:
                raise InvalidEvidence("invalid status")


def summarize(data):
    """Validate every field before computing gates, including unselected groups."""
    validate(data)
    summary = {}
    for gate, groups in GATES.items():
        values = {data[group][field] for group in groups for field in FIELDS[group]}
        summary[gate] = (
            "FAIL" if "FAIL" in values else "NOT_TESTED" if "NOT_TESTED" in values else "PASS"
        )
    return summary


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    gate = DEFAULT_GATE
    if len(argv) == 3 and argv[1] == "--gate" and argv[2] in GATES:
        gate = argv[2]
    elif len(argv) != 1:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        # Read only the explicitly supplied sanitized document, with a hard limit.
        with Path(argv[0]).open("rb") as source:
            raw = source.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise InvalidEvidence("file too large")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
        summary = summarize(data)
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Do not echo paths, unknown keys, input values, or exception details.
        print(INVALID, file=sys.stderr)
        return 2
    # Only fixed labels and validated statuses reach stdout; never raw JSON.
    for group, fields in FIELDS.items():
        for field in fields:
            print(f"{group}.{field}: {data[group][field]}")
    for name, status in summary.items():
        print(f"{name}: {status}")
    print(f"gate: {gate}")
    print(f"result: {summary[gate]}")
    return EXIT_CODES[summary[gate]]


if __name__ == "__main__":
    sys.exit(main())
