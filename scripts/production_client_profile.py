#!/usr/bin/env python3
"""Pure candidate renderer for a future public-CA, hostname-based client.

No export, credentials, DNS changes, connection, or deployment. Endpoint
ownership, public trust, resolver reachability and actual mobile routing
must be established separately. Bootstrap DNS necessarily precedes the tunnel.
"""
import ipaddress
import re
import uuid

LABEL=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",re.ASCII)


def hostname(value):
    if not isinstance(value,str) or not 1<=len(value)<=253 or value!=value.lower():
        raise ValueError("Invalid server hostname")
    labels=value.split(".")
    if len(labels)<2 or any(not LABEL.fullmatch(x) for x in labels):
        raise ValueError("Invalid server hostname")
    if labels[-1] in {"local","localhost","invalid","test","example","onion","internal","lan","home"} or not any(c.isalpha() for c in labels[-1]):
        raise ValueError("Expected public DNS hostname")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("Expected hostname rather than an IP")


def render(host,port,identifier,*,mode):
    host=hostname(host)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError("Invalid server port")
    try:
        if not isinstance(identifier,str) or str(uuid.UUID(identifier))!=identifier or uuid.UUID(identifier).version!=4:
            raise ValueError
    except (ValueError,TypeError,AttributeError):
        raise ValueError("Invalid device identifier") from None
    if mode not in ("android","ios"):
        raise ValueError("Unknown mobile mode")
    inbound={"type":"tun","tag":"mobile-tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],
             "auto_route":True,"mtu":1280}
    if mode=="android":
        inbound["strict_route"]=True
    # A narrowly scoped encrypted bootstrap resolver resolves only the tunnel
    # endpoint. Application DNS continues to use the tunnel. This explicit
    # pre-tunnel DNS path is not a claim of complete DNS-leak prevention.
    return {
        "log":{"level":"warn","disabled":True},
        "dns":{"servers":[
            {"type":"https","tag":"bootstrap","server":"1.1.1.1","server_port":443,
             "path":"/dns-query","tls":{"enabled":True,"server_name":"cloudflare-dns.com","insecure":False}},
            {"type":"udp","tag":"through-tunnel","server":"1.1.1.1","server_port":53,"detour":"family-stage"}],
            "final":"through-tunnel","strategy":"ipv4_only"},
        "inbounds":[inbound],
        "outbounds":[{"type":"vless","tag":"family-stage","server":host,"server_port":port,"uuid":identifier,
                      "domain_resolver":{"server":"bootstrap","strategy":"ipv4_only"},
                      "tls":{"enabled":True,"server_name":host,"insecure":False,"min_version":"1.2"}}],
        "route":{"rules":[{"port":53,"action":"hijack-dns"},{"ip_version":6,"action":"reject"},
                          {"ip_is_private":True,"action":"reject"}],
                 "final":"family-stage","auto_detect_interface":True}}
