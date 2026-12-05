#!/usr/bin/env python3
"""Render offline Certbot/OVH operator artifacts. Never execute or install them."""
import argparse
import json
import os
import re
import stat
import sys

if __package__:
    from .bynet_host_bundle import PlanError, private_parent, require, safe_staging_path, write_bundle
else:
    from bynet_host_bundle import PlanError, private_parent, require, safe_staging_path, write_bundle


BASE = "/var/lib/bynet-acme"
CREDENTIALS = BASE + "/credentials/ovh.ini"
MAX_PLAN_BYTES = 4096
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
BINARIES = ("/usr/bin/certbot", "/opt/certbot/bin/certbot",
            "/opt/bynet-acme/releases/5.10.0/venv/bin/certbot")
SERVERS = {
    "staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "production": "https://acme-v02.api.letsencrypt.org/directory",
}


def dns_name(value):
    require(type(value) is str and 3 <= len(value) <= 253, "Invalid DNS name.")
    labels = value.split(".")
    require(len(labels) >= 2 and all(LABEL.fullmatch(label) for label in labels)
            and re.fullmatch(r"[a-z]{2,63}", labels[-1]) is not None, "Invalid DNS name.")
    return value


def validate_plan(value):
    """Accept only DNS names and a known absolute planned Certbot location."""
    require(type(value) is dict and {"zone", "dns_names"} <= value.keys()
            <= {"zone", "dns_names", "certbot_binary"}, "Plan fields do not match the schema.")
    zone = dns_name(value["zone"])
    names = value["dns_names"]
    require(type(names) is list and 1 <= len(names) <= 4, "Provide one to four DNS names.")
    for name in names:
        dns_name(name)
        require(name == zone or name.endswith("." + zone), "DNS names must be within the zone.")
    require(len(set(names)) == len(names), "Duplicate DNS names.")
    binary = value.get("certbot_binary", BINARIES[0])
    require(type(binary) is str and binary in BINARIES, "Unsupported planned Certbot location.")
    return {"zone": zone, "dns_names": sorted(names), "certbot_binary": binary}


def read_plan(value):
    path = safe_staging_path(value)
    with private_parent(path) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_nlink == 1,
                    "Plan must be an owner-only regular file.")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_PLAN_BYTES + 1)
        finally:
            os.close(fd)
    require(len(raw) <= MAX_PLAN_BYTES, "Plan exceeds size limit.")

    def pairs(items):
        result = {}
        for key, item in items:
            require(key not in result, "Duplicate JSON field.")
            result[key] = item
        return result

    def constant(_):
        raise PlanError("Invalid JSON number.")

    try:
        return validate_plan(json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant))
    except (ValueError, UnicodeError, RecursionError):
        raise PlanError("Invalid certificate plan.") from None


def config_path(environment):
    return f"{BASE}/config/{environment}/cli.ini"


def certbot_config(environment):
    return f"""# Operator installs root:root mode 0600 at {config_path(environment)}.
config-dir = {BASE}/config/{environment}
work-dir = {BASE}/work/{environment}
logs-dir = {BASE}/logs/{environment}
server = {SERVERS[environment]}
authenticator = dns-ovh
dns-ovh-credentials = {CREDENTIALS}
dns-ovh-propagation-seconds = 120
"""


def command(plan, environment, operation):
    # All interpolated values have a strict token grammar or fixed allowlist.
    parts = [plan["certbot_binary"], operation, "--config", config_path(environment),
             "--cert-name", "bynet", "--non-interactive", "--no-directory-hooks"]
    if operation == "certonly":
        parts += ["--agree-tos", "--register-unsafely-without-email"]
        for name in plan["dns_names"]:
            parts += ["--domain", name]
    return " ".join(parts)


def render(value):
    plan = validate_plan(value)
    directories = [BASE] + [BASE + "/" + name for name in ("config", "work", "logs", "credentials")]
    directories += [f"{BASE}/{name}/{environment}" for environment in SERVERS
                    for name in ("config", "work", "logs")]
    renewal = command(plan, "production", "renew")
    scope = f"/domain/zone/{plan['zone']}/*"
    return {
        "ovh.ini.template": """# TEMPLATE ONLY. Replace locally on the operator's host; never send secrets to chat.
# Dedicated DNS zone credentials, separate from existing DynHost credentials.
# Final file: /var/lib/bynet-acme/credentials/ovh.ini, root:root mode 0600.
dns_ovh_endpoint = ovh-eu
dns_ovh_application_key = REPLACE_LOCALLY_APPLICATION_KEY
dns_ovh_application_secret = REPLACE_LOCALLY_APPLICATION_SECRET
dns_ovh_consumer_key = REPLACE_LOCALLY_CONSUMER_KEY
""",
        "ovh-api-scopes.txt": f"""Dedicated DNS zone API credential scopes for operator review:
GET /domain/zone/
GET {scope}
PUT {scope}
POST {scope}
DELETE {scope}

Create/manage credentials only through the operator's provider workflow.
Do not reuse, copy, replace or request existing DynHost credentials.
The renderer accepts no credentials and performs no provider operations.
""",
        "certbot-staging.ini": certbot_config("staging"),
        "certbot-production.ini": certbot_config("production"),
        "operator-steps.txt": f"""REVIEW ONLY: this file is not executable; nothing has been issued or installed.
The root operator must inspect existing state and approve all live actions.
Use maintained Certbot plus certbot-dns-ovh in the same installation.
For the isolated 5.10.0 virtual environment, install from requirements-bynet-acme.txt
in the release checkout. It pins the compatible Lexicon wheel for single-zone OVH
credentials. See docs/bynet-certificates.md before updating this environment.
Confirm the planned executable {plan['certbot_binary']} and dns-ovh plugin locally.
Keep the existing private-CA trial and its certificate/key files unchanged.
Do not modify the global Certbot installation's other lineages or timers.

1. Prepare only the dedicated root-owned tree, after checking for conflicts:
/usr/bin/install -d -o root -g root -m 0700 {' '.join(directories)}
Install this bundle's certbot-staging.ini as {config_path('staging')}.
Install this bundle's certbot-production.ini as {config_path('production')}.
Both configuration files must be root:root mode 0600; no symlink destinations.
Create {CREDENTIALS} locally with the template's four fields, root:root mode 0600.
Every listed directory must remain root:root mode 0700. Never paste secrets into
the plan or chat; no credential copying command is supplied. Inspect permissions
before running Certbot. Do not execute with template placeholders still present.

2. Review CA terms before using --agree-tos. The commands explicitly register
without an email address; the operator must provide separate expiry monitoring.
Run the isolated staging issuance test first (this uses the network):
{command(plan, 'staging', 'certonly')}
Staging certificates are untrusted test output; NEVER deploy them to runtime.
After reviewing DNS cleanup and staging success, production issuance is separate:
{command(plan, 'production', 'certonly')}
Then test renewal against the CA staging service (network; no deploy hook):
{renewal} --dry-run --server {SERVERS['staging']}
The explicit staging server overrides the production URL in cli.ini.
Certbot's --dry-run here is a LIVE ACME test, unlike the renderer's offline --dry-run.

3. Review bynet-acme-renew.service and bynet-acme-renew.timer for operator-managed
installation. The bundle does not install, enable, start or restart any unit.
The timer renews only the production ByNet lineage. Directory hooks are disabled.
No deployment hook or runtime restart is configured. Keep renewal configs free of
pre/post/deploy hooks until a separately reviewed deployment integration exists.
Renewal alone will NOT refresh certificates in active runtime workers.

4. Production output paths (not validated or created by this renderer):
{BASE}/config/production/live/bynet/fullchain.pem
{BASE}/config/production/live/bynet/privkey.pem
These are Certbot-managed symlinks. Do not point runtime directly at them:
runtime requires owner-private regular files, and cannot read this root-only tree.
For optional publication of the production lineage to preconfigured ByNet consumers,
follow docs/bynet-certificate-deployment.md. The separate root helper validates
the chain, hostname, dates and key before publication; its unit integration
is installed only after the consumer migration and operator checks.
""",
        "bynet-acme-renew.service": f"""[Unit]
Description=ByNet isolated Certbot DNS renewal (no runtime deployment)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart={renewal}
TimeoutStartSec=30min
StandardOutput=null
StandardError=null
StateDirectory=bynet-acme
StateDirectoryMode=0700
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths={BASE}
ReadOnlyPaths={BASE}/credentials
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
""",
        "bynet-acme-renew.timer": """[Unit]
Description=ByNet isolated twice-daily certificate renewal schedule

[Timer]
OnCalendar=*-*-* 03,15:00:00
RandomizedDelaySec=1h
Persistent=true
Unit=bynet-acme-renew.service

[Install]
WantedBy=timers.target
""",
    }


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid command arguments. Use --help.\n")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--plan", required=True, help="Absolute owner-private JSON plan; no credentials.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Offline: print only DNS names and planned paths.")
    mode.add_argument("--output", help="Absolute NEW bundle directory under an owner-private staging parent.")
    args = parser.parse_args(argv)
    try:
        plan = read_plan(args.plan)
        artifacts = render(plan)
        if not args.dry_run:
            write_bundle(args.output, artifacts)
        summary = {"zone": plan["zone"], "dns_names": plan["dns_names"], "artifacts": sorted(artifacts),
                   "planned_paths": [plan["certbot_binary"], CREDENTIALS,
                                     config_path("staging"), config_path("production")]}
        if not args.dry_run:
            summary["output"] = args.output
        print(json.dumps(summary, sort_keys=True))
        return 0
    except (OSError, ValueError, UnicodeError, RecursionError):
        print('{"error":"Cannot validate or render certificate artifacts."}', file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
