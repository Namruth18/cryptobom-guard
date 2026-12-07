#!/usr/bin/env python3
"""Starts everything the browser test needs and keeps running:
   * a mock GitHub + GitLab API (so pull requests can be created without real tokens)
   * a local TLS server (so the live-TLS scan has something real to handshake with)
   and writes upload files into e2e/files. Prints one JSON line: {"git": url, "tls_port": n}."""
import io, json, os, sys, time, zipfile
HERE = os.path.dirname(os.path.abspath(__file__)); BE = os.path.join(HERE, "..", "backend")
sys.path.insert(0, BE); sys.path.insert(0, os.path.join(BE, "tests"))
import audit
from mock_git import Mock
from test_remediation import REPO
from test_sniffer import pcap, server_hello

out = os.path.join(HERE, "files"); os.makedirs(out, exist_ok=True)
for name, data in audit.build_extras(None): open(os.path.join(out, name), "wb").write(data)
z = io.BytesIO()
with zipfile.ZipFile(z, "w") as zf:
    for p in ("src/auth.py", "src/A.java", "svc/main.go", "conf/nginx.conf", "Dockerfile"): zf.writestr("proj/" + p, REPO[p])
open(os.path.join(out, "proj.zip"), "wb").write(z.getvalue())
open(os.path.join(out, "traffic.pcap"), "wb").write(pcap([("10.1.1.1", 443, "10.1.1.2", 5555, server_hello(True, 0x1302, 0x11EC, key_len=1120))], os.path.join(out, "_t.pcap")))
os.remove(os.path.join(out, "_t.pcap"))
m = Mock(REPO)
port, *_ = audit.start_tls_server()
print(json.dumps({"git": m.url, "tls_port": port}), flush=True)
while True: time.sleep(3600)
