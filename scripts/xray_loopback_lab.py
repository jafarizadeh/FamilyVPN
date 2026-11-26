#!/usr/bin/env python3
"""Temporary loopback-only VLESS lab; never edits the installed server configuration.

This is an authentication/routing smoke test, NOT a production encrypted tunnel,
external reachability test, or comprehensive home-network isolation test.
"""
import contextlib
import http.server
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import uuid

XRAY = "/usr/local/bin/xray"
PRIVATE_IPS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
               "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
               "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
               "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]

def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def wait_ready(proc, port):
    for _ in range(60):
        if proc.poll() is not None:
            raise RuntimeError("Temporary Xray exited before ready")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return
        except OSError:
            time.sleep(.1)
    raise RuntimeError("Temporary loopback listener not ready")

@contextlib.contextmanager
def xray(config, port, directory, name):
    path = pathlib.Path(directory) / (name + ".json")
    path.write_text(json.dumps(config), encoding="utf-8")
    path.chmod(0o600)
    subprocess.run([XRAY, "run", "-test", "-config", str(path)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    proc = subprocess.Popen([XRAY, "run", "-config", str(path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_ready(proc, port)
        yield
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

def request(proxy, url):
    return subprocess.run(["curl", "--noproxy", "", "--socks5-hostname",
                           f"127.0.0.1:{proxy}", "--connect-timeout", "3",
                           "--max-time", "8", "-fsS", "-o", "/dev/null",
                           "-w", "%{http_code}", url], capture_output=True,
                          text=True, timeout=10)

def client_config(port, server_port, client_id):
    return {"log":{"loglevel":"none"},
            "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks",
                         "settings":{"auth":"noauth","udp":False}}],
            "outbounds":[{"protocol":"vless","settings":{"vnext":[
                {"address":"127.0.0.1","port":server_port,
                 "users":[{"id":client_id,"encryption":"none"}]}]},
                 "streamSettings":{"network":"tcp","security":"none"}}]}

def main():
    os.umask(0o077)
    server_port = unused_port()
    client_id = str(uuid.uuid4())
    canary_hits = []
    class Canary(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            canary_hits.append(1)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"local test")
        def log_message(self, *_):
            pass
    canary = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Canary)
    thread = threading.Thread(target=canary.serve_forever, daemon=True)
    thread.start()
    canary_url = f"http://127.0.0.1:{canary.server_port}/"
    server_config = {
        "log":{"loglevel":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":server_port,"protocol":"vless",
                     "settings":{"clients":[{"id":client_id}],"decryption":"none"},
                     "streamSettings":{"network":"tcp","security":"none"}}],
        "outbounds":[{"tag":"direct","protocol":"freedom"},
                     {"tag":"block","protocol":"blackhole"}],
        "routing":{"domainStrategy":"IPOnDemand",
                   "rules":[{"type":"field","ip":PRIVATE_IPS,"outboundTag":"block"}]}
    }
    try:
        direct = subprocess.run(["curl","--noproxy","*","-fsS","--max-time","5",
                                 "-o","/dev/null",canary_url],capture_output=True,timeout=7)
        assert direct.returncode == 0 and len(canary_hits) == 1, "Canary baseline failed"
        with tempfile.TemporaryDirectory(prefix="familyvpn-lab-") as directory:
            with xray(server_config, server_port, directory, "server"):
                good = unused_port()
                with xray(client_config(good, server_port, client_id), good, directory, "valid"):
                    internet = request(good, "https://example.com")
                    assert internet.returncode == 0 and internet.stdout == "200", "Authenticated HTTPS failed"
                    print("authenticated_vless_https: PASS", flush=True)
                    rejected = request(good, canary_url)
                    assert rejected.returncode != 0 and len(canary_hits) == 1, "Loopback isolation failed"
                    print("private_ipv4_canary_rejected: PASS", flush=True)
                bad = unused_port()
                with xray(client_config(bad, server_port, str(uuid.uuid4())), bad, directory, "invalid"):
                    rejected = request(bad, "https://example.com")
                    assert rejected.returncode != 0, "Unauthorized client was not rejected"
                    print("unauthorized_vless_client_rejected: PASS", flush=True)
        print("temporary_process_cleanup: PASS", flush=True)
    finally:
        canary.shutdown()
        canary.server_close()
        thread.join(timeout=2)
    print("LAB_RESULT: PASS (loopback only; no TLS, WAN or mobile validation)", flush=True)

if __name__ == "__main__":
    main()
