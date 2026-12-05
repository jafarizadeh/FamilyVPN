"""Registered ByNet profiles with explicit TLS trust and optional DNS endpoints."""
from dataclasses import dataclass
import ipaddress
import hashlib
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit

from scripts import external_client_profile as renderer
from scripts import bynet_domain_profile as domain_renderer
from scripts.generate_client_profile import validate_ca, ProfileError
from . import private
from .errors import Error, require, unavailable
from .state import MAX_DEVICES


@dataclass(frozen=True)
class Settings:
    # Numeric home IPv4 also feeds the server-side egress deny rules. Never
    # substitute the optional connect_endpoint for this security setting.
    server: str
    server_name: str
    ca_pem: str
    port_start: int
    api_port_start: int
    xray_binary: str
    xray_version: str
    certificate_file: str
    key_file: str
    public_base_url: str | None = None
    connect_endpoint: str | None = None
    tls_trust: str = "private_ca"

    def fingerprint(self):
        value = [self.server, self.server_name, self.ca_pem.strip(), self.port_start]
        # Preserve already acknowledged legacy settings, while endpoint/trust
        # changes always invalidate an acknowledgement made for another profile.
        if self.connect_endpoint is not None or self.tls_trust != "private_ca":
            value.extend([self.connect_endpoint, self.tls_trust])
        return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()

    @classmethod
    def load(cls, path):
        data = private.decode(private.read(path))
        required = {"server", "server_name", "port_start", "api_port_start",
                    "xray_binary", "xray_version", "certificate_file", "key_file"}
        optional = {"public_base_url", "ca_file", "connect_endpoint", "tls_trust"}
        require(required <= data.keys() <= required | optional, "configuration", "Invalid runtime configuration.")
        trust = data.get("tls_trust", "private_ca")
        require(trust in ("private_ca", "system"), "configuration", "Invalid TLS trust mode.")
        require(("ca_file" in data) == (trust == "private_ca"),
                "configuration", "Private TLS trust requires a CA file; system trust must omit it.")
        strings = required - {"port_start", "api_port_start"}
        if trust == "private_ca":
            strings = strings | {"ca_file"}
        require(all(isinstance(data[k], str) and 1 <= len(data[k]) <= 4096 for k in strings))
        for name in ("port_start", "api_port_start"):
            require(type(data[name]) is int and 1024 <= data[name] <= 65536 - MAX_DEVICES)
        require(abs(data["port_start"] - data["api_port_start"]) >= MAX_DEVICES)
        require(re.fullmatch(r"(?:25|26)\.[0-9]{1,2}\.[0-9]{1,2}", data["xray_version"]) is not None,
                "configuration", "An exact Xray 25.x/26.x version pin is required.")
        try:
            address = ipaddress.IPv4Address(data["server"])
            require(address.is_global and not address.is_multicast and not address.is_reserved)
        except ipaddress.AddressValueError:
            raise Error("configuration", "A validated IPv4 connection setting is required.") from None
        endpoint = data.get("connect_endpoint")
        try:
            domain_renderer.hostname(data["server_name"], public_endpoint=trust == "system")
            if "connect_endpoint" in data:
                domain_renderer.hostname(endpoint, public_endpoint=True)
        except ValueError:
            raise Error("configuration", "Invalid DNS endpoint or TLS server name.") from None
        base = data.get("public_base_url")
        if base is not None:
            require(isinstance(base, str) and len(base) <= 1024)
            try:
                url = urlsplit(base)
                require(url.scheme == "https" and url.hostname and not url.username and not url.password
                        and not url.query and not url.fragment and url.path in ("", "/")
                        and not any(ord(c) < 33 or ord(c) == 127 for c in base) and url.port in (None, 443)
                        and re.fullmatch(r"[A-Za-z0-9.-]+", url.hostname) is not None)
            except ValueError:
                raise Error("configuration", "Invalid public HTTPS base URL.") from None
            base = base.rstrip("/")
        paths = {}
        path_keys = ["xray_binary", "certificate_file", "key_file"]
        if trust == "private_ca":
            path_keys.append("ca_file")
        for key in path_keys:
            value = Path(data[key])
            paths[key] = str(value if value.is_absolute() else Path(path).absolute().parent / value)
        ca = ""
        if trust == "private_ca":
            ca = renderer._trust_anchor(private.read(paths["ca_file"], limit=16384))
        private.read(paths["certificate_file"], limit=16384)
        private.read(paths["key_file"], limit=16384)
        return cls(data["server"], data["server_name"], ca, data["port_start"], data["api_port_start"],
                   paths["xray_binary"], data["xray_version"], paths["certificate_file"], paths["key_file"],
                   base, endpoint, trust)


def supports_direct_ip(settings):
    # This trial is scoped to the existing system-trust ByNet domain
    # installation, not an operator-supplied alternate server address.
    return bool(settings is not None and settings.tls_trust == "system"
                and settings.connect_endpoint is not None
                and settings.connect_endpoint == settings.server_name
                and settings.public_base_url in ("https://" + settings.connect_endpoint,
                                                 "https://" + settings.connect_endpoint + ":443"))


def require_endpoint_mode(settings, data):
    if isinstance(data, dict) and data.get("endpoint_mode") == "direct_ip":
        require(supports_direct_ip(settings), "endpoint_mode_unavailable",
                "Direct-IP trial requires a configured system-trust ByNet domain.", 409)


def envelope(device, token, settings):
    base = settings.public_base_url if settings else None
    return {"device": device, "client_token": token,
            "subscription_url": base + "/s/" + token + "/profile.json" if base else None,
            "status_url": base + "/s/" + token + "/status" if base else None}


def render(store, identity, settings):
    def permitted():
        with store.transaction():
            row, now = store.get(identity), store.now()
            require(store.policy(row, now) == "active", "policy_denied", "Current policy does not permit profile download.", 403)
            if (settings is None or store._status(row, now)["enforcement"] != "available"
                    or row["runtime_config_hash"] != settings.fingerprint()):
                raise unavailable()
            if settings.connect_endpoint is not None:
                require(row["core_version"] == "1.14.7", "unsupported_core",
                        "DNS endpoint profiles require stable sing-box 1.14.7.", 409)
            mode = store.endpoint_mode(identity)
            require(mode in ("default", "direct_ip"), "unavailable",
                    "Profile endpoint mode is unavailable.", 503)
            if mode == "direct_ip":
                require(supports_direct_ip(settings) and row["core_version"] == "1.14.7",
                        "endpoint_mode_unavailable", "Direct-IP trial is unavailable.", 409)
            return row, mode
    row, mode = permitted()
    try:
        if settings.connect_endpoint is None and settings.tls_trust == "private_ca":
            result = renderer.render_tls(settings.server, settings.port_start + row["slot"], row["transport_id"],
                                         settings.ca_pem, server_name=settings.server_name, mode=row["platform"])
        else:
            # Delivery-only exception for the exact existing ByNet public
            # origin. No server runtime configuration/fingerprint change.
            portal = None
            if (settings.tls_trust == "system" and settings.connect_endpoint is not None
                    and settings.connect_endpoint == settings.server_name
                    and settings.public_base_url in ("https://" + settings.connect_endpoint,
                                                     "https://" + settings.connect_endpoint + ":443")):
                portal = settings.connect_endpoint
            result = domain_renderer.render_tls(
                settings.server, settings.port_start + row["slot"], row["transport_id"], settings.ca_pem,
                server_name=settings.server_name, mode=row["platform"],
                connect_endpoint=settings.connect_endpoint, tls_trust=settings.tls_trust,
                portal_host=portal)
            if mode == "direct_ip":
                # Preserve the exact ordinary profile (including TLS SNI,
                # system trust, portal DNS/route, port and identity). Only
                # the initial VPN dial target and its DNS dependency differ.
                vpn = result["outbounds"][0]
                vpn["server"] = settings.server
                vpn.pop("domain_resolver", None)
        if settings.tls_trust == "private_ca":
            # Certificate checks must not hold SQLite's write lock or starve leases.
            with tempfile.TemporaryDirectory(prefix="bynet-trust-") as temp:
                validate_ca(settings.ca_pem, Path(temp))
    except (ValueError, ProfileError, OSError):
        raise unavailable() from None
    _, current_mode = permitted()  # Policy may have changed during validation.
    require(current_mode == mode, "unavailable", "Profile endpoint mode changed; retry download.", 503)
    # Keep the active trial renderer untouched. INFO can contain destinations.
    result["log"] = {"disabled": True}
    return result
