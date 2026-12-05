#!/usr/bin/env python3
"""Independent HTTPS boundary observation; no credentials, no VPN admission."""
import argparse
import datetime as dt
import ipaddress
import json
import re
import subprocess

CHECKS = (
    ("portal", "/app/", 200),
    ("anonymous_status", "/v1/client/status", 401),
    ("anonymous_profile", "/v1/client/profile", 401),
    ("admin_boundary", "/v1/admin/devices", 404),
    ("health_boundary", "/health", 404),
)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
RESULT = re.compile(r"([0-9]{3}) ([0-9]+)\n?\Z")


def valid_host(host):
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        return False
    if host != host.lower() or "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return False
    return all(LABEL.fullmatch(label) for label in host.split(".")) and host.split(".")[-1].isalpha()


def probe(host, path, expected, *, run=subprocess.run):
    if not valid_host(host) or (path, expected) not in [(p, c) for _, p, c in CHECKS]:
        return {"result": "invalid_input", "http_status": None}
    # The first argument disables ~/.curlrc; no proxy, credentials, redirects,
    # custom trust overrides, response body logging or URL query parameters.
    command = [
        "/usr/bin/curl", "--disable", "--noproxy", "*", "--proto", "=https",
        "--tlsv1.2", "--silent", "--connect-timeout", "4", "--max-time", "8",
        "--max-filesize", "1048576", "--output", "/dev/null",
        "--write-out", "%{http_code} %{ssl_verify_result}\n",
        "https://" + host + path,
    ]
    try:
        out = run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                  stderr=subprocess.DEVNULL, timeout=10,
                  env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False)
    except subprocess.TimeoutExpired:
        return {"result": "timeout", "http_status": None}
    except OSError:
        return {"result": "probe_unavailable", "http_status": None}
    if out.returncode:
        reason = {5: "dns_failed", 6: "dns_failed", 7: "connect_failed",
                  28: "timeout", 35: "tls_failed", 51: "tls_untrusted",
                  60: "tls_untrusted", 63: "response_bound"}.get(out.returncode, "https_failed")
        return {"result": reason, "http_status": None}
    try:
        match = RESULT.fullmatch(out.stdout.decode("ascii"))
    except (AttributeError, UnicodeError):
        match = None
    if match is None:
        return {"result": "invalid_probe_result", "http_status": None}
    status, verify = (int(x) for x in match.groups())
    if verify != 0:
        return {"result": "tls_untrusted", "http_status": None}
    if not 100 <= status <= 599:
        return {"result": "invalid_probe_result", "http_status": None}
    return {"result": "ok" if status == expected else "unexpected_status",
            "http_status": status}


def observe(host, *, run=subprocess.run, now=None):
    if not valid_host(host):
        return {"schema_version": 1, "health": "invalid_input",
                "external_vantage_verified": False, "checks": {}}
    now = dt.datetime.now(dt.timezone.utc) if now is None else now
    checks = {name: probe(host, path, code, run=run) for name, path, code in CHECKS}
    return {"schema_version": 1, "timestamp_utc": now.isoformat(),
            "health": "ok" if all(c["result"] == "ok" for c in checks.values()) else "failed",
            "external_vantage_verified": False, "checks": checks}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Public HTTPS hostname only")
    args = parser.parse_args(argv)
    result = observe(args.host)
    print(json.dumps(result, sort_keys=True))
    return {"ok": 0, "failed": 1, "invalid_input": 2}[result["health"]]


if __name__ == "__main__":
    raise SystemExit(main())
