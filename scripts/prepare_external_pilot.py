#!/usr/bin/env python3
"""Prepare a separate, source-restricted external owner-phone pilot.

This does NOT start/enable any service or configure either router. Root-only
on the dedicated test Pi. The pilot has a separate UID and protected files.
Runtime admission and a live source-restriction test are still required.
"""
import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import grp
import shutil
import stat
import subprocess
import sys
import uuid

if __package__:
    from . import private_stage as stage
    from . import check_private_stage as audit
else:
    import private_stage as stage
    import check_private_stage as audit

BASE = Path("/etc/familyvpn-pilot")
UNIT = Path("/etc/systemd/system")
TABLE = "familyvpn_pilot"
USER = "familyvpn-pilot"
SERVICE = "familyvpn-pilot.service"
FIREWALL = "familyvpn-pilot-firewall.service"
GUARD = "familyvpn-pilot-guard.service"
DEFAULT_RUNTIME_SECONDS = 1200
EXTENDED_RUNTIME_SECONDS = 604800
ACCESS_SINGLE_IPV4 = "single_ipv4"
ACCESS_PUBLIC_IPV4 = "authenticated_public_ipv4"
ROAMING_ROUTE_PROBE = "1.1.1.1"
PORT = 18444
CERT_NAME = "familyvpn-pilot.invalid"



def validate_runtime_seconds(value):
    if type(value) is not int or value not in (DEFAULT_RUNTIME_SECONDS,EXTENDED_RUNTIME_SECONDS):
        raise ValueError("Unsupported trial duration")
    return value


def validate_runtime_dir(value):
    if not isinstance(value,str) or not re.fullmatch(
            r"/usr/local/lib/familyvpn-ops/release-[0-9a-f]{16}",value):
        raise ValueError("Invalid managed runtime directory")
    return value


def render_support_units(runtime_dir):
    runtime_dir=validate_runtime_dir(runtime_dir)
    # Restore the already-required baseline at boot without starting the LAN stage.
    baseline="familyvpn-stage-firewall.service familyvpn-stage-guard.timer ssh.service"
    guard=f"""[Unit]
Description=FamilyVPN bounded trial supervisor
ConditionPathExists={BASE}/consumed
Requires={FIREWALL} {baseline}
BindsTo={FIREWALL}
After={FIREWALL} {baseline} network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
RuntimeDirectory=familyvpn-pilot-control
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 {runtime_dir}/pilot_runtime.py guard-managed
Restart=on-failure
RestartSec=10s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/run/familyvpn-pilot-control

[Install]
WantedBy=multi-user.target
"""
    return {GUARD:guard}


def require(value, msg):
    if not value:
        raise RuntimeError(msg)


def global_v4(value):
    if not isinstance(value, str):
        raise ValueError("Invalid public IPv4")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("Invalid public IPv4") from None
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise ValueError("Invalid public IPv4")
    return ip


def validate_endpoints(listen, subnet, wan, mobile):
    addr, lan = stage.validate_network(listen, subnet, "eth0")
    public, source = global_v4(wan), global_v4(mobile)
    if public == source:
        raise ValueError("Mobile source and home endpoint must differ")
    return addr, lan, public, source


def validate_access_policy(value):
    if not isinstance(value,str) or value not in (ACCESS_SINGLE_IPV4,ACCESS_PUBLIC_IPV4):
        raise ValueError("Invalid client access policy")
    return value


def validate_roaming_endpoints(listen,subnet,wan):
    addr,lan=stage.validate_network(listen,subnet,"eth0")
    return addr,lan,global_v4(wan)


def roaming_source_deny(wan):
    # Conservative public-source boundary: includes CGNAT, link-local,
    # documentation, multicast and deprecated 6to4 ranges. The two global
    # anycast exceptions inside 192.0.0/24 are deliberately not phone sources.
    return list(stage.BLOCKED)+["192.88.99.0/24",str(global_v4(str(wan)))+"/32"]


def make_policy(addr,wan,mobile,uid,*,access_policy=ACCESS_SINGLE_IPV4):
    access_policy=validate_access_policy(access_policy)
    addr=ipaddress.IPv4Address(addr)
    wan=global_v4(str(wan))
    if type(uid) is not int or uid<=0:
        raise ValueError("Invalid pilot policy")
    if access_policy==ACCESS_SINGLE_IPV4:
        mobile=global_v4(str(mobile))
        if wan==mobile:raise ValueError("Invalid pilot policy")
        ingress=f'        ip daddr {addr} tcp dport {PORT} iifname "eth0" ip saddr {mobile} counter accept'
    else:
        if mobile is not None:raise ValueError("Roaming access has no fixed client source")
        denied=", ".join(roaming_source_deny(wan))
        ingress=(f'        ip daddr {addr} tcp dport {PORT} iifname "eth0" ip saddr {{ {denied} }} counter drop\n'
                 f'        ip daddr {addr} tcp dport {PORT} iifname "eth0" counter accept')
    # Outbound isolation is identical for either client access policy.
    blocked=list(stage.BLOCKED)+[str(wan)+"/32"]
    rules=f"""table inet {TABLE} {{
    chain input {{
        type filter hook input priority -5; policy accept;
{ingress}
        tcp dport {PORT} counter drop
    }}
    chain output {{
        type filter hook output priority -5; policy accept;
        meta skuid {uid} oifname != "eth0" counter reject
        meta skuid {uid} meta nfproto ipv6 counter reject
        meta skuid {uid} ip daddr {{ {', '.join(blocked)} }} counter reject
    }}
}}
"""
    return rules,blocked


def render_config(original, addr, blocked, ident):
    if not isinstance(ident, str) or str(uuid.UUID(ident)) != ident or uuid.UUID(ident).version != 4:
        raise ValueError("Invalid pilot credential")
    # Only the reviewed stage format is accepted as input. Do not copy any
    # enrolled client credentials or private profiles into the pilot.
    wan = next((x for x in blocked if x.endswith("/32") and
                ipaddress.ip_network(x).network_address.is_global), None)
    if wan is None:
        raise ValueError("Missing current WAN deny")
    audit.check_config(original, addr, ipaddress.ip_network(wan).network_address)
    cfg = copy.deepcopy(original)
    inbound = cfg["inbounds"][0]
    inbound["port"] = PORT
    inbound["tag"] = "family-pilot"
    inbound["settings"]["clients"] = [{"id": ident}]
    tls = inbound["streamSettings"]["tlsSettings"]
    tls["certificates"] = [{"certificateFile": str(BASE/"server.crt"),
                            "keyFile": str(BASE/"server.key")}]
    cfg["routing"]["rules"][0]["ip"] = blocked + ["::/0"]
    return cfg


def render_phone(original, wan, ident, ca):
    wan = global_v4(str(wan))
    if str(uuid.UUID(ident)) != ident or uuid.UUID(ident).version != 4:
        raise ValueError("Invalid pilot credential")
    result = copy.deepcopy(original)
    out = result["outbounds"]
    require(len(out) == 1 and out[0]["type"] == "vless"
            and out[0]["tls"]["enabled"] is True
            and out[0]["tls"]["insecure"] is False
            and out[0]["tls"]["server_name"] == stage.CERT_NAME
            and result["route"]["final"] == out[0]["tag"], "Unexpected phone profile")
    out[0]["server"] = str(wan)
    out[0]["server_port"] = PORT
    out[0]["uuid"] = ident
    out[0]["tls"]["server_name"] = CERT_NAME
    out[0]["tls"]["certificate"] = ca
    return result


def render_units(blocked, *, runtime_seconds=DEFAULT_RUNTIME_SECONDS, runtime_dir=None):
    runtime_seconds=validate_runtime_seconds(runtime_seconds)
    if runtime_seconds==EXTENDED_RUNTIME_SECONDS:
        runtime_dir=validate_runtime_dir(runtime_dir)
    elif runtime_dir is not None:
        raise ValueError("Legacy trial has no managed runtime directory")
    deny = " ".join([*blocked, "::/0"])
    # The firewall remains installed on normal stop. Do not add an ExecStop
    # that removes isolation when the service fails or reaches its time limit.
    firewall = f"""[Unit]
Description=FamilyVPN restricted pilot firewall
Before={SERVICE}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {BASE}/isolation.nft
"""
    service = f"""[Unit]
Description=FamilyVPN restricted external test
ConditionPathExists={BASE}/admitted
Requires={FIREWALL}
BindsTo={FIREWALL}
After={FIREWALL} network-online.target
Wants=network-online.target

[Service]
Type=simple
User={USER}
Group={USER}
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStartPre={stage.XRAY} run -test -config {BASE}/config.json
ExecStart={stage.XRAY} run -config {BASE}/config.json
Restart=no
RuntimeMaxSec=20min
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
IPAddressDeny={deny}
RestrictNetworkInterfaces=eth0
"""
    if runtime_seconds==EXTENDED_RUNTIME_SECONDS:
        service=service.replace(f"ConditionPathExists={BASE}/admitted",
                                f"ConditionPathExists={BASE}/consumed")
        service=service.replace(f"Requires={FIREWALL}",f"Requires={FIREWALL} {GUARD}")
        service=service.replace(f"BindsTo={FIREWALL}",f"BindsTo={FIREWALL} {GUARD}")
        service=service.replace(f"After={FIREWALL} network-online.target",
                                f"After={FIREWALL} {GUARD} network-online.target")
        service=service.replace("Wants=network-online.target",
                                "Wants=network-online.target\nStartLimitIntervalSec=0")
        service=service.replace(f"ExecStartPre={stage.XRAY}",
            f"ExecCondition=+/usr/bin/python3 {runtime_dir}/pilot_runtime.py within-window\n"
            f"ExecStartPre=+/usr/bin/python3 {runtime_dir}/pilot_runtime.py start-check\n"
            f"ExecStartPre={stage.XRAY}")
        service=service.replace(f"ExecStart={stage.XRAY} run -config {BASE}/config.json",
                                f"ExecStart=/usr/bin/python3 {runtime_dir}/pilot_runtime.py run")
        service=service.replace("Restart=no\nRuntimeMaxSec=20min",
            "Restart=on-failure\nRestartSec=10s\nRestartPreventExitStatus=78 124\nRuntimeMaxSec=7d")
        service+="Environment=PYTHONDONTWRITEBYTECODE=1\nReadWritePaths=/run/familyvpn-pilot-control\n\n[Install]\nWantedBy=multi-user.target\n"
    return firewall, service


def run(*cmd, timeout=25, check=True):
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError("Required preparation command failed: " + Path(cmd[0]).name)
    return p


def write(path, data, mode, gid=0):
    if isinstance(data, str):
        data = data.encode()
    with path.open("xb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.chown(path, 0, gid); path.chmod(mode)


def protected(path, mode):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and
            stat.S_IMODE(s.st_mode) == mode and s.st_nlink == 1,
            "Unexpected protected source file")
    return path.read_bytes()


def prepare(listen, lan, wan, mobile):
    addr, lan, wan, mobile = validate_endpoints(listen, lan, wan, mobile)
    require(os.geteuid() == 0, "Root required")
    require(not any(p.exists() or p.is_symlink() for p in
                    (BASE, UNIT/SERVICE, UNIT/FIREWALL)), "Pilot paths already exist")
    require(run("nft","list","table","inet",TABLE,check=False).returncode != 0,
            "Pilot firewall table already exists")
    require(not run("ss","-H","-lnt","sport","=",f":{PORT}").stdout.strip(),
            "Pilot port is occupied")
    route = json.loads(run("ip","-j","-4","route","get",str(mobile)).stdout)
    require(len(route)==1 and route[0].get("dev")=="eth0" and
            route[0].get("prefsrc")==str(addr),"Unexpected mobile return path")
    # Check existing stage policy while it remains unchanged and active.
    audit.audit(addr,lan)
    now = audit.parse_wan(run("curl","--noproxy","*","--interface","eth0","-4",
            "-fsS","--max-time","10","https://www.cloudflare.com/cdn-cgi/trace").stdout)
    require(now==wan,"Current WAN changed")
    require(run("getent","passwd",USER,check=False).returncode==2 and
            run("getent","group",USER,check=False).returncode==2,"Pilot identity already exists")
    original = json.loads(protected(stage.P/"config.json",0o640))
    local_phone = json.loads(protected(Path("/var/lib/familyvpn-mobile-lab/owner-ios.json"),0o600))
    run("openssl","verify","-CAfile",str(stage.P/"ca.crt"),"-verify_hostname",
        stage.CERT_NAME,str(stage.P/"server.crt"))
    run("openssl","x509","-in",str(stage.P/"server.crt"),"-checkend","86400","-noout")
    original_digest = hashlib.sha256((stage.P/"config.json").read_bytes()).digest()
    created_account = False
    created_paths = []
    made_base = False
    os.umask(0o077)
    try:
        run("/usr/sbin/useradd","--system","--user-group","--no-create-home",
            "--home-dir","/nonexistent","--shell","/usr/sbin/nologin",USER)
        created_account = True
        account=pwd.getpwnam(USER); group=grp.getgrnam(USER)
        require(account.pw_uid>0 and account.pw_gid>0 and account.pw_gid==group.gr_gid
                and account.pw_shell=="/usr/sbin/nologin" and account.pw_dir=="/nonexistent"
                and not group.gr_mem and account.pw_uid!=stage.stage_account().pw_uid,
                "Unexpected pilot identity")
        rules, blocked = make_policy(addr,wan,mobile,account.pw_uid)
        ident = str(uuid.uuid4())
        cfg = render_config(original,addr,blocked,ident)
        fw,svc = render_units(blocked)
        BASE.mkdir(mode=0o750); made_base=True
        os.chown(BASE,0,account.pw_gid);BASE.chmod(0o750)
        # Separate 48-hour lab CA and leaf; no existing TLS key is reused.
        run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","2",
            "-subj","/CN=FamilyVPN restricted pilot CA",
            "-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",str(BASE/"ca.key"),"-out",str(BASE/"ca.crt"))
        run("openssl","req","-newkey","rsa:2048","-nodes","-subj",f"/CN={CERT_NAME}",
            "-keyout",str(BASE/"server.key"),"-out",str(BASE/"server.csr"))
        write(BASE/"extensions","basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:"+CERT_NAME+"\n",0o600)
        run("openssl","x509","-req","-in",str(BASE/"server.csr"),"-CA",str(BASE/"ca.crt"),
            "-CAkey",str(BASE/"ca.key"),"-CAcreateserial","-days","2","-extfile",str(BASE/"extensions"),"-out",str(BASE/"server.crt"))
        run("openssl","verify","-CAfile",str(BASE/"ca.crt"),"-verify_hostname",CERT_NAME,str(BASE/"server.crt"))
        for n in ("ca.key","ca.srl","server.csr","extensions"):
            (BASE/n).unlink(missing_ok=True)
        for n in ("ca.crt","server.crt","server.key"):
            os.chown(BASE/n,0,account.pw_gid);(BASE/n).chmod(0o640)
        phone = render_phone(local_phone,wan,ident,(BASE/"ca.crt").read_text())
        for path,data,mode,gid in (
            (BASE/"marker","familyvpn-pilot-prepared-v1\n",0o600,0),
            (BASE/"config.json",json.dumps(cfg,indent=2),0o640,account.pw_gid),
            (BASE/"owner-ios.json",json.dumps(phone,indent=2),0o600,0),
            (BASE/"isolation.nft",rules,0o600,0),
            (BASE/"admission.json",json.dumps({"listen":str(addr),"lan":str(lan),
              "wan":str(wan),"source":str(mobile),"port":PORT}),0o600,0),
            (UNIT/FIREWALL,fw,0o644,0),
            (UNIT/SERVICE,svc,0o644,0)):
            # Paths were checked absent; track only files actually created.
            write(path,data,mode,gid);created_paths.append(path)
        run("runuser","-u",USER,"--",stage.XRAY,"run","-test","-config",str(BASE/"config.json"))
        run("nft","-c","-f",str(BASE/"isolation.nft"))
        run("systemd-analyze","verify",str(UNIT/SERVICE),str(UNIT/FIREWALL))
        run("systemctl","daemon-reload")
        require(run("systemctl","is-active",SERVICE,check=False).returncode!=0 and
                run("systemctl","is-active",FIREWALL,check=False).returncode!=0,
                "Pilot unexpectedly active")
        require(not run("ss","-H","-lnt","sport","=",f":{PORT}").stdout.strip(),"Unexpected pilot listener")
        require(hashlib.sha256((stage.P/"config.json").read_bytes()).digest()==original_digest,
                "Original stage config changed")
        print("SEPARATE_PILOT_CONFIG_AND_FIREWALL_SYNTAX: PASS")
        print("ORIGINAL_STAGE_UNCHANGED: PASS")
        print("PILOT_PREPARED_INACTIVE")
    except BaseException:
        # Nothing was started; remove only newly created files on preparation error.
        for p in reversed(created_paths): p.unlink(missing_ok=True)
        if made_base: shutil.rmtree(BASE)
        run("systemctl","daemon-reload",check=False)
        if created_account: run("/usr/sbin/userdel",USER,check=False)
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("listen","lan","wan","mobile"):p.add_argument("--"+k,required=True)
    a=p.parse_args()
    try:
        prepare(a.listen,a.lan,a.wan,a.mobile)
        return 0
    except Exception:
        print("PILOT_PREPARATION_FAILED; no endpoint or credentials printed",file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
