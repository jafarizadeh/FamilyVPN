#!/usr/bin/env python3
"""Pure client renderer for fresh external TLS and separate REALITY trials.

The caller supplies verified endpoint and fresh protected credentials. Rendering
does not read files, open sockets, issue certificates or change admission policy.
The common mobile schema targets sing-box 1.12+; phone/OS behavior still requires
validation on the actual app. Lab mode exposes only a loopback mixed proxy.
"""
import base64
import ipaddress
import re
import ssl
import uuid

_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)


def _common(endpoint, port, identifier, server_name):
    try:
        if not isinstance(endpoint, str):
            raise ValueError
        address = ipaddress.IPv4Address(endpoint)
        if not address.is_global or address.is_multicast or address.is_reserved:
            raise ValueError
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError
        if not isinstance(identifier, str):
            raise ValueError
        ident = uuid.UUID(identifier)
        if str(ident) != identifier or ident.version != 4 or ident.variant != uuid.RFC_4122:
            raise ValueError
        if not isinstance(server_name, str) or not 1 <= len(server_name) <= 253:
            raise ValueError
        labels = server_name.split(".")
        if (len(labels) < 2 or not all(_DNS_LABEL.fullmatch(x) for x in labels)
                or not any(c.isalpha() for c in labels[-1])):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Invalid external client contract") from None
    return str(address)


def _trust_anchor(ca_pem):
    try:
        if (not isinstance(ca_pem, str) or len(ca_pem) > 16384
                or ca_pem.count("-----BEGIN CERTIFICATE-----") != 1
                or ca_pem.count("-----END CERTIFICATE-----") != 1
                or "PRIVATE KEY" in ca_pem):
            raise ValueError
        ca_pem = ca_pem.strip()
        ssl.PEM_cert_to_DER_cert(ca_pem)
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ca_pem)
    except (ValueError, TypeError, AttributeError, ssl.SSLError):
        raise ValueError("Invalid external trial trust anchor") from None
    return ca_pem


def _render(endpoint, port, identifier, server_name, *, mode, flow, tls, lab_port):
    address = _common(endpoint, port, identifier, server_name)
    if mode in ("android", "ios"):
        if lab_port is not None:
            raise ValueError("Mobile profiles cannot expose a lab listener")
        inbound = {
            "type": "tun", "tag": "bynet-tun",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 1280, "auto_route": True,
        }
    elif mode == "lab":
        if lab_port is None:
            lab_port = 1080
        if type(lab_port) is not int or not 1024 <= lab_port <= 65535:
            raise ValueError("Invalid loopback lab port")
        inbound = {"type": "mixed", "tag": "bynet-lab",
                   "listen": "127.0.0.1", "listen_port": lab_port}
    else:
        raise ValueError("Unknown external client mode")
    profile = {
        "log": {"disabled": False, "level": "info", "timestamp": True},
        "dns": {
            "servers": [{
                "type": "https", "tag": "dns-tunnel", "server": "1.1.1.1",
                "server_port": 443, "path": "/dns-query",
                "tls": {"enabled": True, "server_name": "cloudflare-dns.com", "insecure": False},
                "detour": "bynet",
            }],
            "final": "dns-tunnel", "strategy": "ipv4_only",
        },
        "inbounds": [inbound],
        "outbounds": [{
            "type": "vless", "tag": "bynet", "server": address,
            "server_port": port, "uuid": identifier, "flow": flow,
            "packet_encoding": "xudp", "tls": tls,
        }],
        "route": {
            "rules": [
                {"port": 53, "action": "hijack-dns"},
                {"ip_version": 6, "action": "reject"},
                {"action": "resolve", "server": "dns-tunnel", "strategy": "ipv4_only"},
                {"ip_is_private": True, "action": "reject"},
                {"ip_cidr": [address + "/32"], "action": "reject"},
            ],
            "final": "bynet",
        },
    }
    if mode == "android":
        # sing-box uses this option to enable Android VpnService socket protection.
        profile["route"]["auto_detect_interface"] = True
    return profile


def render_tls(endpoint, port, identifier, ca_pem, *, server_name, mode, lab_port=None):
    """Ordinary VLESS/TLS, with an explicit PEM trust anchor and empty flow."""
    tls = {"enabled": True, "server_name": server_name, "insecure": False,
           "min_version": "1.2", "certificate": _trust_anchor(ca_pem)}
    return _render(endpoint, port, identifier, server_name, mode=mode,
                   flow="", tls=tls, lab_port=lab_port)


def render_reality(endpoint, port, identifier, *, server_name, public_key, short_id,
                   mode, lab_port=None):
    """Independent VLESS/REALITY+Vision; accepts only the server public key."""
    if not isinstance(public_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", public_key):
        raise ValueError("Invalid REALITY public key")
    raw = base64.urlsafe_b64decode(public_key + "=")
    if (len(raw) != 32 or not any(raw)
            or base64.urlsafe_b64encode(raw).decode().rstrip("=") != public_key):
        raise ValueError("Invalid REALITY public key")
    if (not isinstance(short_id, str) or len(short_id) % 2
            or not re.fullmatch(r"[0-9a-f]{2,16}", short_id)):
        raise ValueError("Invalid REALITY short ID")
    tls = {"enabled": True, "server_name": server_name, "insecure": False,
           "utls": {"enabled": True, "fingerprint": "chrome"},
           "reality": {"enabled": True, "public_key": public_key, "short_id": short_id}}
    return _render(endpoint, port, identifier, server_name, mode=mode,
                   flow="xtls-rprx-vision", tls=tls, lab_port=lab_port)
