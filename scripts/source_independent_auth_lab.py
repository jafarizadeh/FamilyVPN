#!/usr/bin/env python3
"""Source-independent identity experiment on one host, loopback listeners only.

The two client source addresses are synthetic loopback addresses. The lab
sends test requests to a public HTTPS page; the server retains the lab's private
destination block. This is not WAN or phone acceptance.
"""
import concurrent.futures
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

from certificate_rotation_lab import ca, leaf, valid, client_config, server_config, require
from xray_loopback_lab import xray, unused_port, request

SOURCES = ("127.0.0.2", "127.0.0.3")


def main():
    require(os.geteuid()!=0,"Run the lab without root")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="familyvpn-source-auth-") as tmp:
        root=Path(tmp)
        trust=ca(root,"lab-ca");pair=leaf(root,"lab-leaf",trust)
        require(valid(pair,trust[1]),"Invalid lab TLS material")
        ident=str(uuid.uuid4()); sp=unused_port()
        with xray(server_config(sp,ident,pair),sp,root,"server"):
            for index,source in enumerate(SOURCES):
                port=unused_port()
                good=client_config(port,sp,ident,trust[1])
                good["outbounds"][0]["sendThrough"]=source
                with xray(good,port,root,f"valid-{index}"):
                    # Observe the actual peer while a batch of small HTTPS probes is in flight.
                    def fetch():
                        p=request(port,"https://example.com")
                        return p.returncode==0 and p.stdout=="200"
                    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                        futures=[pool.submit(fetch) for _ in range(6)]
                        seen=False
                        until=time.monotonic()+8
                        while time.monotonic()<until:
                            sock=subprocess.run(["ss","-H","-tn","state","established","sport","=",":"+str(sp)],
                                                capture_output=True,text=True,timeout=4,check=True)
                            peers=[line.split()[-1].rsplit(":",1)[0].strip("[]") for line in sock.stdout.splitlines() if line.strip()]
                            seen=seen or source in peers
                            if all(f.done() for f in futures):break
                            time.sleep(.025)
                        require(all(f.result(timeout=12) for f in futures),"Authorized HTTPS probe failed")
                        require(seen,"Actual connected source not observed")
                    print(f"SOURCE_{index+1}_SAME_AUTHORIZED_ID_ACCEPTED: PASS",flush=True)
                    bad_port=unused_port()
                    bad=client_config(bad_port,sp,str(uuid.uuid4()),trust[1])
                    bad["outbounds"][0]["sendThrough"]=source
                    with xray(bad,bad_port,root,f"invalid-{index}"):
                        denied=request(bad_port,"https://example.com")
                        require(denied.returncode!=0,"Unknown identity connected")
                        require(fetch(),"Positive control after rejection failed")
                        print(f"SOURCE_{index+1}_UNAUTHORIZED_ID_REJECTED: PASS",flush=True)
    print("SOURCE_INDEPENDENT_AUTH_LAB_PASS; loopback peer addresses; no WAN or carrier proof",flush=True)

if __name__=="__main__":
    main()
