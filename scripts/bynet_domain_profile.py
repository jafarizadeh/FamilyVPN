#!/usr/bin/env python3
"""Pure ByNet profile extension for an optional DNS endpoint and system TLS trust.

The established external-trial renderer remains untouched. A numeric home IPv4
is always required for destination denial; a DNS endpoint never replaces it.
The optional portal exception also uses the bootstrap resolver for its exact name.
No file reads, DNS lookups, listeners or network connections happen here.
"""
import re

from scripts import external_client_profile as renderer

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
_NONPUBLIC_SUFFIXES = {
    "local", "localhost", "localdomain", "invalid", "test", "example",
    "onion", "internal", "lan", "home", "arpa", "alt",
}


def hostname(value, *, public_endpoint=False):
    """Require a canonical ASCII FQDN, without silently normalizing input.

    Private-CA certificate names may use private suffixes for legacy support.
    Public endpoints reject local/special-use suffixes. This validates syntax,
    not DNS ownership, reachability, certificate issuance or resolved addresses.
    """
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        raise ValueError("Invalid ByNet DNS hostname")
    labels = value.split(".")
    if (len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels)
            or not any("a" <= char <= "z" for char in labels[-1])):
        raise ValueError("Invalid ByNet DNS hostname")
    try:
        # Validate ACE labels without accepting Unicode or alternate spellings.
        for label in labels:
            if label.startswith("xn--"):
                if label.encode("ascii").decode("idna").encode("idna").decode("ascii") != label:
                    raise ValueError
    except (UnicodeError, ValueError):
        raise ValueError("Invalid ByNet DNS hostname") from None
    if public_endpoint and labels[-1] in _NONPUBLIC_SUFFIXES:
        raise ValueError("A public ByNet DNS hostname is required")
    return value


def render_tls(server, port, identifier, ca_pem, *, server_name, mode,
               connect_endpoint=None, tls_trust="private_ca", lab_port=None,
               portal_host=None):
    """Render a candidate while retaining the numeric home-address deny rule.

    System trust deliberately omits an embedded private CA and keeps certificate
    chain and hostname verification enabled. The optional connect_endpoint is
    only a DNS name; server still must be a validated public IPv4.
    """
    if tls_trust not in ("private_ca", "system"):
        raise ValueError("Invalid ByNet TLS trust mode")
    hostname(server_name, public_endpoint=tls_trust == "system")
    if connect_endpoint is not None:
        hostname(connect_endpoint, public_endpoint=True)
    if portal_host is not None:
        hostname(portal_host, public_endpoint=True)
        if tls_trust != "system" or portal_host != connect_endpoint or portal_host != server_name:
            raise ValueError("Portal exception requires the same public TLS and endpoint name")
    tls = {"enabled": True, "server_name": server_name, "insecure": False,
           "min_version": "1.2"}
    if tls_trust == "private_ca":
        tls["certificate"] = renderer._trust_anchor(ca_pem)
    elif ca_pem != "":
        raise ValueError("System TLS trust cannot include a private CA")
    profile = renderer._render(server, port, identifier, server_name,
                               mode=mode, flow="", tls=tls, lab_port=lab_port)
    profile["log"] = {"disabled": True}
    if tls_trust == "system":
        profile["certificate"] = {"store": "system"}
    if connect_endpoint is not None:
        outbound = profile["outbounds"][0]
        outbound["server"] = connect_endpoint
        outbound["domain_resolver"] = {
            "server": "dns-bootstrap", "strategy": "ipv4_only",
        }
        # The new HTTPS DNS type dials directly by default. Its numeric server
        # and explicit verified TLS name avoid recursively resolving a resolver.
        # The default application DNS remains dns-tunnel. Only the exact
        # explicitly enabled portal hostname below may use this resolver.
        profile["dns"]["servers"].append({
            "type": "https", "tag": "dns-bootstrap", "server": "1.1.1.1",
            "server_port": 443, "path": "/dns-query",
            "tls": {"enabled": True, "server_name": "cloudflare-dns.com",
                    "insecure": False, "min_version": "1.2"},
        })
    if portal_host is not None:
        # The public TCP/443 endpoint is dedicated to the ByNet HTTPS
        # gateway, not the VPN transport. Route only that exact public
        # IPv4 and port directly, without depending on TLS sniffing or
        # a browser exposing its hostname before route selection.
        # The gateway still enforces Host/SNI and authentication. This
        # is deliberately an endpoint exception, not an arbitrary-domain
        # direct outbound or an OS-level route exclusion. A changed
        # public IPv4 requires refreshed, reviewed profile settings.
        home = server + "/32"
        profile["dns"]["rules"] = [
            {"domain": [portal_host], "action": "route", "server": "dns-bootstrap"},
        ]
        profile["outbounds"].append({"type": "direct", "tag": "bynet-portal-direct",
                                     "domain_resolver": {"server": "dns-bootstrap", "strategy": "ipv4_only"}})
        rules = profile["route"]["rules"]
        rules[2:2] = [
            {"ip_cidr": [home], "network": "tcp", "port": 443,
             "action": "route", "outbound": "bynet-portal-direct",
             "override_address": server, "override_port": 443},
        ]
    return profile
