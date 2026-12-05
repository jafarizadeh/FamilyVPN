#!/usr/bin/env python3
"""Exercise native certificate reload on one disposable loopback Xray worker."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import uuid

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.bynet import private, runtime
from scripts.bynet_certificate_deploy import exchange
from scripts.bynet_runtime_lab import EchoServer, Stream, TCPEcho, available_block

VERSION = "26.11.9"
NAME = "synthetic.invalid"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def openssl(root, *args):
    subprocess.run(["openssl", *args], cwd=root, check=True, timeout=15, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def certificates(root):
    openssl(root, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=Disposable reload CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.pem")
    (root / "leaf.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
                                   "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + NAME + "\n")
    fingerprints = []
    for serial, name in enumerate(("current", "candidate"), 1):
        directory = root / name
        directory.mkdir(mode=0o700)
        openssl(root, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", "/CN=" + NAME, "-keyout", name + "/privkey.pem", "-out", "leaf.csr")
        openssl(root, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", str(serial), "-days", "1", "-extfile", "leaf.ext",
                "-out", name + "/fullchain.pem")
        leaf = directory / "fullchain.pem"
        fingerprints.append(hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf.read_text())).digest())
        for file in directory.iterdir():
            file.chmod(0o400)
        directory.chmod(0o711)
    return fingerprints


def tls_leaf(context, port):
    with socket.create_connection(("127.0.0.1", port), timeout=1) as raw:
        with context.wrap_socket(raw, server_hostname=NAME) as peer:
            check(not peer.session_reused, "Fresh TLS handshake required")
            return hashlib.sha256(peer.getpeercert(binary_form=True)).digest()


def stop(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=10)


def run(binary, interval):
    version = runtime.checked([str(binary), "version"]).splitlines()[0]
    check(version.startswith("Xray " + VERSION + " ") and "676eaf6" in version, "Pinned Xray required")
    with tempfile.TemporaryDirectory(prefix="bynet-cert-reload-lab-") as temp, contextlib.ExitStack() as cleanup:
        root = Path(temp)
        initial, renewed = certificates(root)
        context = ssl.create_default_context(cafile=str(root / "ca.pem"))
        context.options |= ssl.OP_NO_TICKET
        data_port, api_port = available_block()
        echo = EchoServer(("127.0.0.1", 0), TCPEcho)
        echo_port = echo.server_address[1]
        threading.Thread(target=echo.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        cleanup.callback(echo.server_close)
        cleanup.callback(echo.shutdown)
        identity = str(uuid.uuid4())
        settings = SimpleNamespace(server="192.0.2.1", port_start=data_port, api_port_start=api_port,
                                   certificate_file=str(root / "current/fullchain.pem"),
                                   key_file=str(root / "current/privkey.pem"))
        config = runtime.config(settings, {"slot": 0, "transport_id": identity}, lab_ports=(echo_port,))
        # Lab traffic can reach only this echo server. The final block handles
        # any destination not matched by the loopback lab exception.
        config["routing"]["rules"] = [rule for rule in config["routing"]["rules"]
                                      if rule.get("ip") != ["0.0.0.0/0"]]
        if interval:
            # Synthetic leaves have no AIA/OCSP URL; this is a lab-only timer.
            config["inbounds"][0]["streamSettings"]["tlsSettings"]["certificates"][0]["ocspStapling"] = interval
        conf = root / "worker.json"
        private.write_new(conf, json.dumps(config))
        proc = subprocess.Popen([str(binary), "run", "-config", str(conf)], cwd=root,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cleanup.callback(stop, proc)
        deadline = time.monotonic() + 8
        while True:
            try:
                first = tls_leaf(context, data_port)
                break
            except ConnectionRefusedError:
                check(proc.poll() is None and time.monotonic() < deadline, "Worker failed to start")
                time.sleep(.05)
        check(first == initial, "Initial certificate did not match")
        session = Stream(data_port, identity, root / "ca.pem", echo_port)
        cleanup.callback(session.close)
        for _ in range(16):
            session.ping(b"a" * 32768)
        before = runtime.stats(str(binary), api_port)
        check(min(before) >= 16 * 32768, "Initial traffic counters were unavailable")
        start = time.monotonic()
        exchange(root / "candidate", root / "current")
        deadline = start + (interval or 3600) + 20
        while True:
            check(proc.poll() is None, "Original worker exited")
            session.ping()
            observed = tls_leaf(context, data_port)
            if observed == renewed:
                break
            check(observed == initial and time.monotonic() < deadline, "New certificate was not observed")
            time.sleep(.2 if interval else 3)
        delay = time.monotonic() - start
        after = runtime.stats(str(binary), api_port)
        session.ping(b"b" * 32768)
        final = runtime.stats(str(binary), api_port)
        check(all(post >= pre and end - post >= 32768 for pre, post, end in zip(before, after, final)),
              "Original worker traffic counters did not persist and advance")
        check(proc.poll() is None, "Original worker did not survive verification")
        return {"version": VERSION, "commit": "676eaf6", "pid_unchanged": True, "same_stream_echo": True,
                "new_leaf_on_fresh_tls": True, "ocsp_stapling_seconds": interval, "seconds_to_observe": round(delay, 2),
                "counters_before": before, "counters_at_reload": after, "counters_after": final}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--xray-binary", type=Path, required=True)
    parser.add_argument("--accelerated", action="store_true", help="Use a two-second OCSP/reload interval in the lab.")
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(run(args.xray_binary.resolve(strict=True), 2 if args.accelerated else 0), sort_keys=True))
