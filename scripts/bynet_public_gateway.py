#!/usr/bin/env python3
"""Render a Caddy customer HTTPS gateway to stdout; no files or services changed.

The upstream MUST be the separate serve-public listener, never the private
administration listener. This renderer does not inspect a live host or install
Caddy, certificates, trust roots, accounts, services, DNS, or firewall rules.
"""
import argparse
import ipaddress
import json
from pathlib import PurePosixPath
import re
import sys


REVIEWED_CADDY_VERSION = (2, 11, 9)
UPSTREAM = "127.0.0.1:8789"
RAW_URI = "{http.request.orig_uri}"
PORTAL_ASSETS = (
    "index.html", "portal.css", "portal.js", "qr.js", "zxing.min.js",
    "sw.js", "manifest.webmanifest", "icon-192.png", "icon-512.png", "zxing-license.txt",
    "vazirmatn-regular.woff2", "vazirmatn-semibold.woff2", "vazirmatn-bold.woff2", "vazirmatn-license.txt",
)
PUBLIC_PATHS = ("/app/",) + tuple("/app/" + name for name in PORTAL_ASSETS) + (
    "/v1/client/status", "/v1/client/profile",
)
SUBSCRIPTION_PATTERN = r"^/s/[A-Za-z0-9_-]{43}/(profile[.]json|status)$"
PRIVATE_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
SECURITY_HEADERS = (
    ("Cache-Control", "no-store"), ("Pragma", "no-cache"),
    ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"), ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Content-Security-Policy", "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
)


class GatewayError(ValueError):
    """Fixed diagnostics only: never echo caller input or a path."""


def require(condition, message):
    if not condition:
        raise GatewayError(message)


def _path(value):
    require(type(value) is str and 1 <= len(value) <= 4096,
            "Invalid artifact path.")
    path = PurePosixPath(value)
    require(path.is_absolute() and str(path) == value and len(path.parts) > 1
            and all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part)
                    and part not in (".", "..") for part in path.parts[1:]),
            "Use a canonical absolute artifact path.")
    return value


def _hostname(value):
    require(type(value) is str and 1 <= len(value) <= 253 and "." in value,
            "A canonical DNS hostname is required.")
    require(all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in value.split(".")) and not value.replace(".", "").isdigit(),
            "A canonical DNS hostname is required.")
    return value


def _listen(value):
    try:
        require(type(value) is str, "Invalid listen address.")
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise GatewayError("Invalid listen address.") from None
    private = [network for network in PRIVATE_NETWORKS if address in network]
    require(str(address) == value and (value == "127.0.0.1" or (
        private and address not in (private[0].network_address, private[0].broadcast_address))),
        "Bind only to IPv4 loopback or an explicit RFC1918 unicast address.")
    return value


def _response(code, body="Request denied.\n", *, location=None):
    headers = {key: [value] for key, value in SECURITY_HEADERS}
    headers["Content-Type"] = ["text/plain; charset=utf-8"]
    if location:
        headers["Location"] = [location]
    return {"handler": "static_response", "status_code": code,
            "headers": headers, "body": body}


def _deny(match, code):
    return {"match": match, "handle": [_response(code)], "terminal": True}


def render_config(*, public_host="vpn.example.com", public_port=8443,
                  listen_ipv4="127.0.0.1", listen_port=8443,
                  storage_root="/var/lib/bynet-public/caddy",
                  certificate_file=None, key_file=None):
    """Return fresh standard Caddy JSON using validated, non-secret parameters."""
    host, listen = _hostname(public_host), _listen(listen_ipv4)
    require(type(public_port) is int and (public_port == 443 or 1024 <= public_port <= 65535),
            "Invalid external HTTPS port.")
    require(type(listen_port) is int and 1024 <= listen_port <= 65535
            and listen_port not in (8787, 8788, 8789, 18444), "Invalid HTTPS listen port.")
    storage = _path(storage_root)
    require((certificate_file is None) == (key_file is None),
            "Supply both certificate and key file paths.")
    if certificate_file is not None:
        _path(certificate_file)
        _path(key_file)
        require(certificate_file != key_file, "Certificate and key paths must differ.")
    authority = host if public_port == 443 else host + ":" + str(public_port)
    origin = "https://" + authority

    # 'path' matchers normalize decoded/traversal paths. These match the original
    # RequestURI exactly, including any query, percent escape or duplicate slash.
    # Header placeholders join ALL values with commas, so duplicates cannot pass
    # an exact Origin comparison (unlike the any-value 'header' matcher).
    routes = [
        {"handle": [{"handler": "headers", "response": {
            "set": {key: [value] for key, value in SECURITY_HEADERS},
            "delete": ["Server"], "deferred": True,
        }}]},
        _deny([{"not": [{"vars": {"{http.request.hostport}": [authority]}}]}], 421),
        _deny([{"not": [{"method": ["GET"]}]}], 405),
        _deny([{"not": [
            {"header": {"Origin": None}},
            {"vars": {"{http.request.header.Origin}": [origin]}},
        ]}], 403),
        # A top-level browser navigation to the public, credential-free shell
        # may originate at a different site (e.g. a shared portal link). Strip
        # only that exact navigation's Fetch-Site header; keep the independent
        # backend and gateway restrictions for API and subscription requests.
        # Caddy ORs entries within vars, and ORs the matcher sets inside not.
        # NOT (NOT path OR NOT site OR NOT mode OR NOT dest) requires ALL four
        # singleton vars matchers. The header matcher additionally requires both
        # Origin and Authorization to be absent; empty fields count as present.
        {"match": [{
            "not": [
                {"not": [{"vars": {RAW_URI: ["/", "/app", "/app/", "/app/index.html"]}}]},
                {"not": [{"vars": {"{http.request.header.Sec-Fetch-Site}": ["cross-site", "same-site"]}}]},
                {"not": [{"vars": {"{http.request.header.Sec-Fetch-Mode}": ["navigate"]}}]},
                {"not": [{"vars": {"{http.request.header.Sec-Fetch-Dest}": ["document"]}}]},
            ],
            "header": {"Origin": None, "Authorization": None},
        }], "handle": [{"handler": "headers",
                       "request": {"delete": ["Sec-Fetch-Site"]}}]},
        _deny([{"not": [
            {"header": {"Sec-Fetch-Site": None}},
            {"vars": {"{http.request.header.Sec-Fetch-Site}": ["same-origin", "none"]}},
        ]}], 403),
        _deny([
            {"header": {"Expect": []}},
            {"header": {"Transfer-Encoding": []}},
            {"not": [
                {"header": {"Content-Length": None}},
                {"vars": {"{http.request.header.Content-Length}": ["0"]}},
            ]},
        ], 400),
        {"match": [{"vars": {RAW_URI: ["/", "/app"]}}],
         "handle": [_response(308, "", location="/app/")], "terminal": True},
        {"match": [
            {"vars": {RAW_URI: list(PUBLIC_PATHS)}},
            {"vars_regexp": {RAW_URI: {"name": "bynet_subscription", "pattern": SUBSCRIPTION_PATTERN}}},
        ], "handle": [{
            "handler": "reverse_proxy",
            "upstreams": [{"dial": UPSTREAM}],
            "headers": {"request": {
                "set": {"Host": [UPSTREAM], "Origin": ["http://" + UPSTREAM]},
                "delete": ["Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
                           "X-Forwarded-Proto", "X-Real-IP"],
            }},
            "transport": {"protocol": "http", "dial_timeout": "3s",
                          "response_header_timeout": "5s"},
        }], "terminal": True},
        {"handle": [_response(404)], "terminal": True},
    ]
    server = {
        "listen": [listen + ":" + str(listen_port)],
        "protocols": ["h1", "h2"],
        "strict_sni_host": True,
        "max_header_bytes": 16384,
        "read_header_timeout": "5s", "read_timeout": "10s",
        "write_timeout": "15s", "idle_timeout": "30s",
        "tls_connection_policies": [{"match": {"sni": [host]}}],
        "automatic_https": {"disable_redirects": True},
        "routes": routes,
        "errors": {"routes": [{"handle": [_response("{http.error.status_code}", "Request unavailable.\n")]}]},
    }
    config = {
        "admin": {"disabled": True, "config": {"persist": False}},
        # Access logging is not enabled. Discard both structured runtime logs
        # and the Go stdlib sink: proxy errors can otherwise include URL tokens.
        "logging": {"logs": {"default": {"writer": {"output": "discard"}}},
                    "sink": {"writer": {"output": "discard"}}},
        "storage": {"module": "file_system", "root": storage},
        "apps": {"http": {"https_port": listen_port, "servers": {"bynet_public": server}}},
    }
    if certificate_file is None:
        config["apps"]["pki"] = {"certificate_authorities": {"local": {"install_trust": False}}}
        config["apps"]["tls"] = {
            "certificates": {"automate": [host]},
            "automation": {"policies": [{"subjects": [host], "issuers": [{"module": "internal"}]}]},
        }
    else:
        server["automatic_https"] = {"disable": True}
        config["apps"]["tls"] = {"certificates": {
            "load_files": [{"certificate": certificate_file, "key": key_file}],
        }}
    return config


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Invalid gateway arguments. Use --help.\n")


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("--public-host", default="vpn.example.com")
    parser.add_argument("--public-port", type=int, default=8443,
                        help="External URL port: 8443 for local staging; 443 behind reviewed NAT.")
    parser.add_argument("--listen-ipv4", default="127.0.0.1",
                        help="Loopback by default; an explicit RFC1918 address for later host staging.")
    parser.add_argument("--listen-port", type=int, default=8443)
    parser.add_argument("--storage-root", default="/var/lib/bynet-public/caddy")
    parser.add_argument("--certificate-file")
    parser.add_argument("--key-file")
    args = parser.parse_args(argv)
    try:
        config = render_config(**vars(args))
    except GatewayError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(config, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
