#!/usr/bin/env python3
"""Render local-profile candidates for the private TLS stage.

Inputs are protected runtime data, never tracked examples with real identifiers.
No command-line export, deployment, certificate installation or network access.
The mobile TUN config is a candidate requiring validation on each actual phone.
"""
import ipaddress
import ssl
import uuid


def validate_profile(profile, ca_pem):
    message = "Invalid private stage profile or CA"
    try:
        if not isinstance(profile, dict) or set(profile) != {"address", "port", "id", "serverName"}:
            raise ValueError
        addr = ipaddress.IPv4Address(profile["address"])
        if not any(addr in ipaddress.IPv4Network(n) for n in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError
        if type(profile["port"]) is not int or profile["port"] != 18443:
            raise ValueError
        ident = profile["id"]
        if not isinstance(ident, str) or str(uuid.UUID(ident)) != ident or uuid.UUID(ident).version != 4:
            raise ValueError
        if profile["serverName"] != "familyvpn-stage.invalid":
            raise ValueError
        if (not isinstance(ca_pem, str) or len(ca_pem) > 16384 or
                ca_pem.count("-----BEGIN CERTIFICATE-----") != 1 or
                ca_pem.count("-----END CERTIFICATE-----") != 1):
            raise ValueError
        ca_pem = ca_pem.strip()
        ssl.PEM_cert_to_DER_cert(ca_pem)
        # Parse the certificate as an actual trust anchor, not merely base64.
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ca_pem)
    except (ValueError, TypeError, AttributeError, ssl.SSLError):
        raise ValueError(message) from None
    return str(addr), ident, ca_pem


def render(profile, ca_pem, *, mode, socks_port=None):
    addr, ident, ca = validate_profile(profile, ca_pem)
    if mode == "socks":
        if type(socks_port) is not int or not 1024 <= socks_port <= 65535:
            raise ValueError("Invalid loopback test port")
        inbound = {"type": "socks", "tag": "local-test", "listen": "127.0.0.1",
                   "listen_port": socks_port}
        rules = []
    elif mode in ("android", "ios"):
        if socks_port is not None:
            raise ValueError("Mobile candidate must not expose a SOCKS listener")
        inbound = {"type": "tun", "tag": "mobile-tun",
                   "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                   "auto_route": True, "mtu": 1280}
        if mode == "android":
            inbound["strict_route"] = True
        rules = [{"port": 53, "action": "hijack-dns"},
                 {"ip_version": 6, "action": "reject"},
                 {"ip_is_private": True, "action": "reject"}]
    else:
        raise ValueError("Unknown profile mode")
    return {
        "log": {"level": "warn", "disabled": True},
        "dns": {"servers": [{"type": "udp", "tag": "through-stage", "server": "1.1.1.1",
                              "server_port": 53, "detour": "family-stage"}],
                "final": "through-stage", "strategy": "ipv4_only"},
        "inbounds": [inbound],
        "outbounds": [{"type": "vless", "tag": "family-stage", "server": addr,
                       "server_port": profile["port"], "uuid": ident,
                       "tls": {"enabled": True, "server_name": profile["serverName"],
                               "insecure": False, "min_version": "1.2",
                               "certificate": ca}}],
        "route": {"rules": rules, "final": "family-stage",
                  **({"auto_detect_interface": True} if mode != "socks" else {})}
    }
