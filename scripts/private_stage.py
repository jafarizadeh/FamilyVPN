#!/usr/bin/env python3
"""Prepare a private, TLS-authenticated Xray stage on the dedicated Pi.

Root only. New, dedicated files and nftables table; does not edit existing
Xray, SSH, router configuration or enable public forwarding. The stage is
not enabled at boot. Removal requires a marker; see the Phase 04 review for
ownership and failure-mode limitations. This script has no dry-run mode.
"""
import argparse
import grp
import ipaddress
import json
import os
import pathlib
import pwd
import shutil
import subprocess
import uuid

P = pathlib.Path("/etc/familyvpn-stage")
UNIT = pathlib.Path("/etc/systemd/system")
FIREWALL = "familyvpn-stage-firewall.service"
SERVICE = "familyvpn-stage.service"
STAGE_USER = "familyvpn-stage"
TABLE = "familyvpn_stage"
XRAY = "/usr/local/bin/xray"
PORT = 18443
CERT_NAME = "familyvpn-stage.invalid"
BLOCKED = ["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
           "169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
           "192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24",
           "224.0.0.0/4","240.0.0.0/4"]

def validate_identity(account, group, accounts, groups):
    """Refuse root, shared identities, interactive accounts and group overlap."""
    if (account.pw_name != STAGE_USER or type(account.pw_uid) is not int
            or type(account.pw_gid) is not int or account.pw_uid <= 0
            or account.pw_gid <= 0 or account.pw_shell not in
            ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")
            or account.pw_dir != "/nonexistent" or group.gr_name != STAGE_USER
            or group.gr_gid != account.pw_gid
            or any(n != STAGE_USER for n in group.gr_mem)):
        raise RuntimeError("Invalid dedicated stage identity")
    if any(a.pw_name != STAGE_USER and
           (a.pw_uid == account.pw_uid or a.pw_gid == account.pw_gid) for a in accounts):
        raise RuntimeError("Stage UID or primary group is shared")
    if any(g.gr_name != STAGE_USER and
           (g.gr_gid == account.pw_gid or STAGE_USER in g.gr_mem) for g in groups):
        raise RuntimeError("Unexpected stage supplementary group or shared GID")
    return account


def stage_account():
    return validate_identity(pwd.getpwnam(STAGE_USER), grp.getgrnam(STAGE_USER),
                             pwd.getpwall(), grp.getgrall())


def validate_network(listen, subnet, interface):
    """Validate stage inputs without inspecting interfaces or changing the host."""
    message = "Expected eth0 and an RFC1918 LAN host in a /24 to /30 subnet"
    try:
        if not isinstance(listen, str) or not isinstance(subnet, str):
            raise ValueError
        addr = ipaddress.IPv4Address(listen)
        lan = ipaddress.IPv4Network(subnet, strict=True)
        rfc1918 = (ipaddress.IPv4Network(x) for x in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        if (interface != "eth0" or not any(lan.subnet_of(n) for n in rfc1918)
                or addr not in lan or addr in (lan.network_address, lan.broadcast_address)
                or not 24 <= lan.prefixlen <= 30):
            raise ValueError
    except (ValueError, TypeError):
        # Do not echo operational addresses or malformed input in errors.
        raise ValueError(message) from None
    return addr, lan

def run(*cmd, check=True, input=None, timeout=30):
    r = subprocess.run(cmd, input=input, text=True, capture_output=True, timeout=timeout)
    if check and r.returncode:
        # Do not print subprocess output: configuration may contain credentials.
        raise RuntimeError(f"{cmd[0]} failed (exit {r.returncode})")
    return r

def put(path, content, mode=0o640, gid=0):
    with path.open("x", encoding="utf-8") as f:
        f.write(content)
    os.chown(path, 0, gid)
    path.chmod(mode)

def dump(path, data, mode=0o640, gid=0):
    put(path, json.dumps(data, indent=2) + "\n", mode, gid)

def service_state(unit):
    fields = ("LoadState", "ActiveState", "MainPID", "ControlPID", "ControlGroup")
    args = ["systemctl", "show", unit]
    for field in fields:
        args += ["-p", field]
    values = {}
    for line in run(*args).stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in fields or key in values:
            raise RuntimeError("Unexpected systemd state output")
        values[key] = value
    if set(values) != set(fields):
        raise RuntimeError("Incomplete systemd state; keeping isolation")
    return values


def confirm_stopped(unit, state=None):
    state = service_state(unit) if state is None else state
    if (state["LoadState"] not in ("loaded", "not-found")
            or state["ActiveState"] not in ("inactive", "failed")
            or state["MainPID"] != "0" or state["ControlPID"] != "0"):
        raise RuntimeError("Stage process exit not confirmed; keeping isolation")
    group = state["ControlGroup"]
    if group:
        # Only the dedicated service's own cgroup is a valid inspection target.
        if group != "/system.slice/" + unit:
            raise RuntimeError("Unexpected stage cgroup; keeping isolation")
        base = pathlib.Path("/sys/fs/cgroup")
        if not (base / "cgroup.controllers").is_file():
            raise RuntimeError("Cannot confirm cgroup v2 state; keeping isolation")
        cgroup = base / group.lstrip("/")
        if cgroup.exists():
            values = dict(line.split() for line in (cgroup / "cgroup.events").read_text().splitlines())
            if values.get("populated") != "0":
                raise RuntimeError("Stage cgroup not empty; keeping isolation")


def stop_confirmed(unit):
    before = service_state(unit)
    if before["LoadState"] == "not-found":
        confirm_stopped(unit, before)
        return
    if before["LoadState"] != "loaded":
        raise RuntimeError("Unrecognized unit state; keeping isolation")
    # Never ignore a stop error or timeout. Firewall removal is downstream.
    run("systemctl", "stop", unit)
    confirm_stopped(unit)


def cleanup():
    marker = P / "deployment.marker"
    if P.is_symlink() or not marker.is_file() or marker.is_symlink() or marker.read_text() != "familyvpn-stage-v1\n":
        raise RuntimeError("No verified stage marker; refusing removal")
    # Keep the table and recovery files if stopping Xray is uncertain.
    stop_confirmed(SERVICE)
    stop_confirmed(FIREWALL)
    if run("nft", "list", "table", "inet", TABLE, check=False).returncode == 0:
        run("nft", "delete", "table", "inet", TABLE)
    for unit in (SERVICE, FIREWALL):
        (UNIT / unit).unlink(missing_ok=True)
    shutil.rmtree(P)
    run("systemctl", "daemon-reload")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen")
    ap.add_argument("--lan")
    ap.add_argument("--interface", default="eth0")
    ap.add_argument("--remove", action="store_true")
    a = ap.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Root required on dedicated test host.")
    if a.remove:
        cleanup()
        print("STAGE_REMOVED")
        return
    try:
        addr, lan = validate_network(a.listen, a.lan, a.interface)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    interfaces = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", a.interface).stdout)
    if not any(x.get("local") == str(addr) for i in interfaces for x in i.get("addr_info", [])):
        raise SystemExit("Listen address is not on the dedicated Ethernet interface")
    if any(x.exists() or x.is_symlink() for x in (P, UNIT/FIREWALL, UNIT/SERVICE)):
        raise SystemExit("Stage files already exist; refusing overwrite")
    if run("nft", "list", "table", "inet", TABLE, check=False).returncode == 0:
        raise SystemExit("Stage table already exists; refusing overwrite")
    if run("systemctl", "is-active", "xray", check=False).returncode == 0:
        raise SystemExit("Existing original Xray active; refusing a concurrent private test")
    if run("ss", "-H", "-lnt", "sport", "=", f":{PORT}").stdout.strip():
        raise SystemExit("Staging port in use")
    trace = run("curl", "--noproxy", "*", "-4", "-fsS", "--max-time", "10",
                "https://www.cloudflare.com/cdn-cgi/trace").stdout
    wan = ipaddress.IPv4Address(next(line[3:] for line in trace.splitlines() if line.startswith("ip=")))
    if not wan.is_global:
        raise SystemExit("Could not establish current public IPv4")
    user = stage_account()
    os.umask(0o077)
    P.mkdir(mode=0o750)
    os.chown(P, 0, user.pw_gid)
    P.chmod(0o750)  # mkdir is affected by the restrictive umask
    try:
        put(P/"deployment.marker", "familyvpn-stage-v1\n", 0o600)
        # Private CA for stage only; CA signing key removed after issuing server cert.
        run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","30",
            "-subj","/CN=FamilyVPN temporary stage CA","-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",str(P/"ca.key"),"-out",str(P/"ca.crt"))
        run("openssl","req","-newkey","rsa:2048","-nodes","-subj",f"/CN={CERT_NAME}",
            "-keyout",str(P/"server.key"),"-out",str(P/"server.csr"))
        put(P/"extensions","basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:"+CERT_NAME+"\n",0o600)
        run("openssl","x509","-req","-in",str(P/"server.csr"),"-CA",str(P/"ca.crt"),
            "-CAkey",str(P/"ca.key"),"-CAcreateserial","-days","30","-extfile",str(P/"extensions"),"-out",str(P/"server.crt"))
        run("openssl","verify","-CAfile",str(P/"ca.crt"),"-verify_hostname",CERT_NAME,str(P/"server.crt"))
        for x in ("ca.key","ca.srl","server.csr","extensions"):
            (P/x).unlink(missing_ok=True)
        for x in ("ca.crt","server.crt","server.key"):
            os.chown(P/x,0,user.pw_gid); (P/x).chmod(0o640)
        client_id = str(uuid.uuid4())
        # The active staging profile is held locally and is never printed.
        dump(P/"owner-test.json", {"address":str(addr),"port":PORT,"id":client_id,"serverName":CERT_NAME},0o600)
        deny = BLOCKED+[str(wan)+"/32"]
        config = {
          "log":{"loglevel":"warning","access":"none"},
          "dns":{"servers":["1.1.1.1","1.0.0.1"],"queryStrategy":"UseIPv4"},
          "inbounds":[{"tag":"family-stage","listen":str(addr),"port":PORT,"protocol":"vless",
            "settings":{"clients":[{"id":client_id}],"decryption":"none"},
            "streamSettings":{"network":"tcp","security":"tls",
              "tlsSettings":{"minVersion":"1.2","certificates":[{"certificateFile":str(P/"server.crt"),"keyFile":str(P/"server.key")}]}}}],
          "outbounds":[{"tag":"direct","protocol":"freedom","settings":{},
              "streamSettings":{"sockopt":{"domainStrategy":"ForceIPv4"}}},
              {"tag":"blocked","protocol":"blackhole"}],
          "routing":{"domainStrategy":"IPOnDemand","rules":[
             {"type":"field","ip":deny+["::/0"],"outboundTag":"blocked"}]}}
        dump(P/"config.json",config,0o640,user.pw_gid)
        rules=f"""table inet {TABLE} {{
  chain input {{
    type filter hook input priority -5; policy accept;
    tcp dport {PORT} ip daddr {addr} iifname "lo" accept
    tcp dport {PORT} ip daddr {addr} iifname "{a.interface}" ip saddr {lan} accept
    tcp dport {PORT} ip daddr {addr} counter reject
  }}
  chain output {{
    type filter hook output priority -5; policy accept;
    meta skuid {user.pw_uid} ct direction reply ct state established,related accept
    meta skuid {user.pw_uid} ip daddr {{ {', '.join(deny)} }} counter reject
    meta skuid {user.pw_uid} meta nfproto ipv6 counter reject
  }}
}}
"""
        put(P/"isolation.nft",rules,0o600)
        run("nft","-c","-f",str(P/"isolation.nft"))
        put(UNIT/FIREWALL,f"""[Unit]
Description=FamilyVPN private staging isolation
Before={SERVICE}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {P}/isolation.nft
ExecStop=-/usr/sbin/nft delete table inet {TABLE}
""",0o644)
        put(UNIT/SERVICE,f"""[Unit]
Description=FamilyVPN private staging Xray
Requires={FIREWALL}
BindsTo={FIREWALL}
After={FIREWALL} network-online.target
Wants=network-online.target

[Service]
Type=simple
User={STAGE_USER}
Group={STAGE_USER}
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStartPre={XRAY} run -test -config {P}/config.json
ExecStart={XRAY} run -config {P}/config.json
Restart=no
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
AmbientCapabilities=
""",0o644)
        run("runuser","-u",STAGE_USER,"--",XRAY,"run","-test","-config",str(P/"config.json"))
        run("systemd-analyze","verify",str(UNIT/FIREWALL),str(UNIT/SERVICE))
        run("systemctl","daemon-reload")
        run("systemctl","start",SERVICE)
        run("systemctl","is-active",SERVICE)
        run("systemctl","is-active",FIREWALL)
        print("PRIVATE_STAGE_STARTED")
    except BaseException:
        cleanup()
        raise

if __name__ == "__main__":
    main()
