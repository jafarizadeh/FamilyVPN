#!/usr/bin/env python3
"""Disposable Xray TLS certificate rotation test. Non-root; loopback only.

Use a temporary private CA solely to exercise the renewal mechanics. This
does not issue a public certificate, configure ACME or deploy anything.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from xray_loopback_lab import xray, unused_port, request, PRIVATE_IPS

HOST = "familyvpn-rotation.invalid"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def openssl(*args, check=True):
    p = subprocess.run(["openssl", *map(str,args)], capture_output=True, timeout=20)
    if check and p.returncode:
        raise RuntimeError("OpenSSL laboratory operation failed")
    return p


def ca(root, label):
    key, cert = root/(label+".key"), root/(label+".crt")
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","2",
            "-subj","/CN=FamilyVPN disposable rotation CA",
            "-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",key,"-out",cert)
    return key,cert


def leaf(root, label, issuer, hostname=HOST):
    key, cert, csr, ext = (root/(label+s) for s in (".key",".crt",".csr",".ext"))
    openssl("req","-newkey","rsa:2048","-nodes","-subj","/CN="+hostname,
            "-keyout",key,"-out",csr)
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:"+hostname+"\n")
    openssl("x509","-req","-in",csr,"-CA",issuer[1],"-CAkey",issuer[0],
            "-set_serial",str(uuid.uuid4().int),"-days","1","-extfile",ext,"-out",cert)
    return key,cert


def valid(pair, trust, name=HOST):
    try:
        key,cert=pair
        p=openssl("verify","-CAfile",trust,"-verify_hostname",name,cert,check=False)
        if p.returncode: return False
        p=openssl("x509","-checkend","3600","-noout","-in",cert,check=False)
        if p.returncode: return False
        return openssl("pkey","-in",key,"-pubout").stdout == openssl("x509","-in",cert,"-pubkey","-noout").stdout
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return False


def server_config(port, ident, pair):
    key,cert=pair
    return {"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,
              "protocol":"vless","settings":{"clients":[{"id":ident}],"decryption":"none"},
              "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"minVersion":"1.2",
                   "certificates":[{"certificateFile":str(cert),"keyFile":str(key)}]}}}],
            "outbounds":[{"tag":"internet","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}],
            "routing":{"domainStrategy":"IPOnDemand","rules":[{"type":"field","ip":PRIVATE_IPS+["::/0"],"outboundTag":"blocked"}]}}


def client_config(port,server,ident,trust):
    return {"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,
              "protocol":"socks","settings":{"auth":"noauth","udp":False}}],
            "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":server,
              "users":[{"id":ident,"encryption":"none"}]}]},
              "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":HOST,
              "minVersion":"1.2","certificates":[{"usage":"verify","certificateFile":str(trust)}]}}}]}


def fetch(port):
    p=request(port,"https://example.com")
    return p.returncode==0 and p.stdout=="200"


def main():
    require(os.geteuid()!=0,"Run this laboratory as an ordinary account")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="familyvpn-cert-rotation-") as tmp:
        root=Path(tmp)
        trusted=ca(root,"trusted");wrong=ca(root,"wrong")
        before=leaf(root,"original",trusted)
        renewed=leaf(root,"renewed",trusted)
        wronghost=leaf(root,"wrong-host",trusted,"different.invalid")
        untrusted=leaf(root,"wrong-ca",wrong)
        require(valid(before,trusted[1]) and valid(renewed,trusted[1]),"Positive certificate validation failed")
        require(before[0].read_bytes()!=renewed[0].read_bytes() and
                before[1].read_bytes()!=renewed[1].read_bytes(),"Renewal did not change certificate/key")
        print("FRESH_LEAF_AND_KEY_VALIDATED: PASS",flush=True)
        for label,pair in (("WRONG_HOSTNAME",wronghost),("UNTRUSTED_ISSUER",untrusted),
                            ("MISMATCHED_KEY",(before[0],renewed[1]))):
            require(not valid(pair,trusted[1]),"Unsafe renewal candidate accepted")
            print(label+"_PREVALIDATION_REJECTED: PASS",flush=True)
        sp=unused_port();cp=unused_port();ident=str(uuid.uuid4())
        client=client_config(cp,sp,ident,trusted[1])
        with xray(client,cp,root,"unchanged-client"):
            with xray(server_config(sp,ident,before),sp,root,"original-server"):
                require(fetch(cp),"Original certificate connection failed")
                print("ORIGINAL_TLS_AUTHENTICATED: PASS",flush=True)
            # Same running client process and trust configuration across restart.
            # This proves reconnect, not uninterrupted existing calls.
            with xray(server_config(sp,ident,renewed),sp,root,"renewed-server"):
                require(fetch(cp),"Renewed certificate rejected by unchanged profile")
                print("RENEWED_CERT_WITH_UNCHANGED_CLIENT_PROFILE: PASS",flush=True)
            with xray(server_config(sp,ident,untrusted),sp,root,"untrusted-server"):
                require(not fetch(cp),"Untrusted certificate accepted")
                print("CLIENT_REJECTS_UNTRUSTED_REPLACEMENT: PASS",flush=True)
            with xray(server_config(sp,ident,renewed),sp,root,"restored-server"):
                require(fetch(cp),"Positive control after untrusted replacement failed")
                print("LAST_KNOWN_GOOD_RESTORED: PASS",flush=True)
    print("CERT_ROTATION_LAB_PASS; private CA only; no ACME issuance or live server edits",flush=True)

if __name__=="__main__":
    main()
