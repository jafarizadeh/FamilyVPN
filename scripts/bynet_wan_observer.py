#!/usr/bin/env python3
"""Trusted IPv4 observations; no enforcement, installation, or live CLI mode."""

import http.client
import io
import ipaddress
import json
import re
import socket
import ssl
import time

MAX_BODY = 8192
MAX_WIRE = 32768
REQUEST_SECONDS = 1.5
COLLECTION_MS = 8000
MAX_AGE_MS = 10000
MAX_CLOCK = 2**53 - 1
# Public service bootstrap constants, never operator/device addresses.
RESOLVERS = (("resolver_cloudflare", "cloudflare-dns.com", "1.1.1.1", "/dns-query"),
             ("resolver_google", "dns.google", "8.8.8.8", "/resolve"))
REFLECTORS = (("reflector_ipify", "api4.ipify.org"),
              ("reflector_aws", "checkip.amazonaws.com"))


class ObservationError(ValueError):
    """Fixed-message failure; never expose response or exception details."""


def monotonic_ms():
    return time.monotonic_ns() // 1_000_000


def _ipv4(value, public=True):
    if type(value) is not str:
        raise ObservationError("invalid address")
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise ObservationError("invalid address") from None
    if (str(address) != value or address.is_multicast or address.is_reserved
            or address.is_loopback or address.is_link_local or address.is_unspecified
            or (public and not address.is_global)):
        raise ObservationError("invalid address")
    return value


def _hostname(value):
    if (type(value) is not str or len(value) > 253 or "." not in value
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                   for part in value.split("."))):
        raise ObservationError("invalid hostname")
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ObservationError("duplicate field")
        result[key] = value
    return result


def _json(body):
    if type(body) is not bytes or len(body) > MAX_BODY:
        raise ObservationError("invalid body")
    return json.loads(body.decode("utf-8"), object_pairs_hook=_unique,
                      parse_constant=lambda _: _reject())


def _reject():
    raise ObservationError("invalid response")


def _dns(body, hostname, *, bootstrap=False):
    data = _json(body)
    if (type(data) is not dict or type(data.get("Status")) is not int
            or data["Status"] != 0 or data.get("TC") is not False
            or data.get("CD") is not False
            or (not bootstrap and data.get("AD") is not True)):
        _reject()
    question = data.get("Question")
    # DNS JSON commonly represents the root with a final dot. No other
    # normalization (case, whitespace, suffix matching) is allowed.
    names = (hostname, hostname + ".")
    if (type(question) is not list or len(question) != 1
            or type(question[0]) is not dict or set(question[0]) != {"name", "type"}
            or question[0]["name"] not in names
            or type(question[0]["type"]) is not int or question[0]["type"] != 1):
        _reject()
    answers = data.get("Answer")
    if type(answers) is not list or not 1 <= len(answers) <= (16 if bootstrap else 1):
        _reject()
    aliases, records = {}, {}
    def canonical(value):
        if type(value) is not str:
            _reject()
        return _hostname(value[:-1] if value.endswith(".") else value)
    for answer in answers:
        if (type(answer) is not dict or set(answer) != {"name", "type", "TTL", "data"}
                or type(answer["type"]) is not int
                or type(answer["TTL"]) is not int
                or not 0 <= answer["TTL"] <= 2**32 - 1):
            _reject()
        owner = canonical(answer["name"])
        if answer["type"] == 1:
            records.setdefault(owner, []).append(_ipv4(answer["data"]))
        elif bootstrap and answer["type"] == 5:
            if owner in aliases:
                _reject()
            aliases[owner] = canonical(answer["data"])
        else:
            _reject()
    # CNAME is permitted only for HTTPS reflector bootstrapping. The actual
    # VPN hostname must still have precisely one directly authenticated A.
    name, visited = hostname, set()
    while name in aliases:
        if name in visited or name in records or len(visited) >= 4:
            _reject()
        visited.add(name)
        name = aliases[name]
    if set(aliases) != visited or set(records) != {name}:
        _reject()
    addresses = records[name]
    if len(addresses) > (12 if bootstrap else 1) or len(set(addresses)) != len(addresses):
        _reject()
    return addresses


class _DeadlineReader(io.RawIOBase):
    """Bound every underlying TLS read, including headers and chunk framing."""

    def __init__(self, sock, deadline, clock):
        self.sock, self.deadline, self.clock = sock, deadline, clock
        self.remaining = MAX_WIRE

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining_time = self.deadline - self.clock()
        if remaining_time <= 0 or self.remaining <= 0:
            _reject()
        self.sock.settimeout(remaining_time)
        size = self.sock.recv_into(buffer, min(len(buffer), self.remaining))
        self.remaining -= size
        return size


class _ResponseSocket:
    def __init__(self, sock, deadline, clock):
        self.reader = _DeadlineReader(sock, deadline, clock)

    def makefile(self, mode):
        return io.BufferedReader(self.reader)


class HTTPSIPv4Transport:
    """Explicit opt-in transport. No DNS, environment proxy, redirect, or shell APIs.

    Only fixed service IDs are accepted. Reflector endpoint A lookup uses the
    fixed Cloudflare HTTPS resolver, not the machine's resolver configuration.
    """

    def __init__(self, *, clock=time.monotonic):
        self.clock = clock

    def _get(self, host, destination, path, source, deadline, accept):
        context = ssl.create_default_context()
        # Never accept an externally supplied/insecure SSLContext.
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.bind((source, 0))
            remaining = deadline - self.clock()
            if remaining <= 0:
                _reject()
            raw.settimeout(remaining)
            raw.connect((_ipv4(destination), 443))
            remaining = deadline - self.clock()
            if remaining <= 0:
                _reject()
            raw.settimeout(remaining)
            with context.wrap_socket(raw, server_hostname=host) as tls:
                remaining = deadline - self.clock()
                if remaining <= 0:
                    _reject()
                tls.settimeout(remaining)
                tls.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                             f"Accept: {accept}\r\nAccept-Encoding: identity\r\n"
                             "Connection: close\r\n\r\n").encode("ascii"))
                with http.client.HTTPResponse(_ResponseSocket(tls, deadline, self.clock)) as response:
                    response.begin()
                    if (response.status != 200 or response.getheader("Location") is not None
                            or response.getheader("Content-Encoding") not in (None, "identity")):
                        _reject()
                    lengths = response.headers.get_all("Content-Length", [])
                    encodings = response.headers.get_all("Transfer-Encoding", [])
                    if (len(lengths) > 1 or len(encodings) > 1 or (lengths and encodings)
                            or (encodings and encodings != ["chunked"])):
                        _reject()
                    if lengths and (not re.fullmatch(r"[0-9]{1,5}", lengths[0])
                                    or int(lengths[0]) > MAX_BODY):
                        _reject()
                    body = response.read(MAX_BODY + 1)
                    if (len(body) > MAX_BODY or self.clock() >= deadline
                            or (lengths and len(body) != int(lengths[0]))):
                        _reject()
                    return body

    def __call__(self, service, hostname, source_ipv4, timeout):
        _hostname(hostname)
        _ipv4(source_ipv4, public=False)
        if not 0 < timeout <= REQUEST_SECONDS:
            _reject()
        deadline = self.clock() + timeout
        for identifier, host, destination, path in RESOLVERS:
            if service == identifier:
                return self._get(host, destination,
                                 f"{path}?name={hostname}&type=A&do=false&cd=false",
                                 source_ipv4, deadline, "application/dns-json")
        for identifier, host in REFLECTORS:
            if service == identifier:
                _, resolver_host, destination, path = RESOLVERS[0]
                bootstrap = self._get(resolver_host, destination,
                                      f"{path}?name={host}&type=A&do=false&cd=false",
                                      source_ipv4, deadline, "application/dns-json")
                # Endpoint lookup is authenticated, but need not itself have AD.
                # TLS still authenticates the reflector hostname at destination.
                address = _dns(bootstrap, host, bootstrap=True)[0]
                return self._get(host, address, "/", source_ipv4, deadline, "text/plain")
        _reject()


def collect(hostname, source_ipv4, *, transport, clock=monotonic_ms):
    """Return only planner fields. transport and clock are trusted dependencies.

    Invalid observations retain their fixed record slot with empty proof. The
    library result contains sensitive observations: never log or persist it.
    """
    result = {"now_ms": 0, "reflectors": [], "resolvers": []}
    for source, _ in REFLECTORS:
        result["reflectors"].append({"source": source, "address": None, "observed_ms": None})
    for source, *_ in RESOLVERS:
        result["resolvers"].append({"source": source, "answers": [], "ad": False,
                                    "qname": hostname, "qtype": "A", "observed_ms": None})
    previous = None
    clock_broken = False

    def tick():
        nonlocal previous, clock_broken
        try:
            value = clock()
        except Exception:
            clock_broken = True
            raise
        if (clock_broken or type(value) is not int or not 0 <= value <= MAX_CLOCK
                or (previous is not None and value < previous)):
            clock_broken = True
            _reject()
        previous = value
        return value

    try:
        _hostname(hostname)
        _ipv4(source_ipv4, public=False)
        start = tick()
        records = result["reflectors"] + result["resolvers"]
        for record in records:
            sampled = tick()  # Conservative request-start time, never completion time.
            if sampled - start >= COLLECTION_MS:
                _reject()
            timeout = min(REQUEST_SECONDS, (COLLECTION_MS - (sampled - start)) / 1000)
            try:
                body = transport(record["source"], hostname, source_ipv4, timeout)
                finished = tick()
                if finished - sampled >= timeout * 1000:
                    _reject()
                if "address" in record:
                    if type(body) is not bytes or len(body) > 64:
                        _reject()
                    text = body.decode("ascii")
                    if text.endswith("\r\n"):
                        text = text[:-2]
                    elif text.endswith("\n"):
                        text = text[:-1]
                    address = _ipv4(text)
                    record.update(address=address, observed_ms=sampled)
                else:
                    answers = _dns(body, hostname)
                    record.update(answers=answers, ad=True, observed_ms=sampled)
            except Exception:
                # Dependency/parse errors must never expose details or grant proof.
                pass
        result["now_ms"] = tick()
        if (result["now_ms"] - start >= COLLECTION_MS
                or any(r["observed_ms"] is not None
                       and result["now_ms"] - r["observed_ms"] >= MAX_AGE_MS for r in records)):
            _reject()
    except Exception:
        # A broken clock invalidates the entire batch, not just one sample.
        for record in result["reflectors"] + result["resolvers"]:
            record["observed_ms"] = None
    return result


def main(argv=None):
    """Deliberately offline CLI: no argument/input echo, files, or network calls."""
    print(json.dumps({"ok": False, "status": "offline_only", "enforcement": False}, sort_keys=True))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
