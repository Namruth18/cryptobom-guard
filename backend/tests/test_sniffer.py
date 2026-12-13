import io, json, os, socket, ssl, struct, sys, threading
from types import SimpleNamespace
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scapy.all import Ether, IP, TCP, Raw, wrpcap
from scanner_engine import ScanCtx, scan_bytes
import sniffer
from rules import dedupe
import test_scanner as ts
from cryptography.hazmat.primitives import serialization


def record(ct, ver, body): return bytes([ct]) + struct.pack(">H", ver) + struct.pack(">H", len(body)) + body
def hs(t, body): return bytes([t]) + len(body).to_bytes(3, "big") + body


def server_hello(version13, cipher, group=None, key_len=32, legacy=0x0303):
    ex = b""
    if version13: ex += struct.pack(">HHH", 43, 2, 0x0304)
    if group is not None: ex += struct.pack(">HHH", 51, 4 + key_len, group) + struct.pack(">H", key_len) + b"\1" * key_len
    body = struct.pack(">H", legacy) + b"\2" * 32 + b"\0" + struct.pack(">H", cipher) + b"\0" + struct.pack(">H", len(ex)) + ex
    return record(22, 0x0303, hs(2, body)) + record(20, 0x0303, b"\1") + record(23, 0x0303, b"\x99" * 40)


def pcap(streams, path):
    """streams: list of (src, sport, dst, dport, bytes) -> segmented packets, like a real capture."""
    pk = []
    for src, sp, dst, dp, data in streams:
        seq = 1000
        for i in range(0, len(data), 1200):                # force TCP segmentation / reassembly
            chunk = data[i:i + 1200]
            pk.append(Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, seq=seq) / Raw(chunk)); seq += len(chunk)
    wrpcap(path, pk)
    return open(path, "rb").read()


def run(data, name="cap.pcap"):
    c = ScanCtx(); scan_bytes(c, name, data); return c


def test_go_sniffer_certificates_are_decoded_for_python_analyzer(monkeypatch):
    monkeypatch.setenv("CRYPTOBOM_GO_SNIFFER", "cryptobom-go-sniffer-test")
    output = {"packets": 1, "flows": [{"certs": ["AQID"]}]}
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout=json.dumps(output).encode(), stderr=b"")

    monkeypatch.setattr(sniffer.subprocess, "run", fake_run)
    result = sniffer._run_go_sniffer(["pcap"], input_data=b"capture")
    assert calls[0][0] == ["cryptobom-go-sniffer-test", "pcap"]
    assert calls[0][1]["input"] == b"capture"
    assert result["flows"][0]["certs"] == [b"\x01\x02\x03"]


def test_hybrid_group_detected_definitively(tmp_path):
    data = pcap([("10.0.0.5", 443, "10.0.0.9", 51000, server_hello(True, 0x1302, 0x11EC, key_len=1120))], str(tmp_path / "a.pcap"))
    c = run(data)
    f = {x["algorithm"]: x for x in dedupe(c.findings)}
    assert "X25519MLKEM768" in f and f["X25519MLKEM768"]["severity"] == "SAFE"
    assert "AES-256" in f and "TLSv1.3" in f and not any(x["severity"] == "HIGH" for x in c.findings)
    t = c.tls_flows[0]
    assert t["pq_hybrid"] is True and t["group"] == "X25519MLKEM768" and t["negotiated"]["cipher"] == "TLS_AES_256_GCM_SHA384" and t["passive"]


def test_classical_and_legacy_flagged(tmp_path):
    c1 = run(pcap([("10.0.0.5", 443, "10.0.0.9", 1, server_hello(True, 0x1301, 0x001D))], str(tmp_path / "b.pcap")))
    assert {"X25519", "AES-128"} <= {x["algorithm"] for x in c1.findings} and c1.tls_flows[0]["pq_hybrid"] is False
    c2 = run(pcap([("10.0.0.6", 8443, "10.0.0.9", 2, server_hello(False, 0x0005, legacy=0x0301))], str(tmp_path / "c.pcap")))
    a = {x["algorithm"]: x["severity"] for x in c2.findings}
    assert a["TLSv1.0"] == "CRITICAL" and a["RC4"] == "CRITICAL" and a["RSA"] == "HIGH"       # static-RSA key transport + RC4 on TLS 1.0


def test_real_handshake_through_recording_relay(tmp_path):
    """Capture a *real* OpenSSL TLS 1.2 + TLS 1.3 handshake through a relay, turn it into a pcap, analyse it."""
    key, cert = ts.make_cert(2048)
    cp, kp = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(cp, kp)
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); sport = srv.getsockname()[1]
    threading.Thread(target=lambda: [threading.Thread(target=lambda c=srv.accept()[0]: (sctx.wrap_socket(c, server_side=True).recv(1)), daemon=True).start() for _ in range(2)], daemon=True).start()
    rel = socket.socket(); rel.bind(("127.0.0.1", 0)); rel.listen(5); rport = rel.getsockname()[1]
    caps = []

    def relay():
        for _ in range(2):
            cs, _ = rel.accept(); ss = socket.create_connection(("127.0.0.1", sport)); rec = {"c": b"", "s": b""}; caps.append(rec)
            def pump(a, b, k):
                try:
                    while True:
                        d = a.recv(4096)
                        if not d: break
                        if len(rec[k]) < 16000: rec[k] += d
                        b.sendall(d)
                except OSError: pass
                try: b.shutdown(socket.SHUT_WR)
                except OSError: pass
            threading.Thread(target=pump, args=(cs, ss, "c"), daemon=True).start(); threading.Thread(target=pump, args=(ss, cs, "s"), daemon=True).start()
    threading.Thread(target=relay, daemon=True).start()
    for maxv, host in ((ssl.TLSVersion.TLSv1_2, "svc12.local"), (ssl.TLSVersion.TLSv1_3, "svc13.local")):
        cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); cctx.check_hostname = False; cctx.verify_mode = ssl.CERT_NONE; cctx.maximum_version = maxv
        with cctx.wrap_socket(socket.create_connection(("127.0.0.1", rport)), server_hostname=host) as s: s.send(b"x"); s.recv(1) if False else None
    import time; time.sleep(0.5)
    streams = []
    for i, rec in enumerate(caps):
        streams += [("192.168.1.10", 40000 + i, "203.0.113.%d" % (i + 1), 443, rec["c"]), ("203.0.113.%d" % (i + 1), 443, "192.168.1.10", 40000 + i, rec["s"])]
    c = run(pcap(streams, str(tmp_path / "r.pcap")))
    by = {t["host"]: t for t in c.tls_flows}
    assert by["svc12.local"]["negotiated"]["version"] == "TLSv1.2" and by["svc13.local"]["negotiated"]["version"] == "TLSv1.3"
    assert by["svc13.local"]["negotiated"]["cipher"].startswith("TLS_") and by["svc13.local"]["group"]
    assert any(cert["key_size"] == 2048 for cert in c.certificates), "TLS1.2 certificate should be readable passively"
    assert by["svc12.local"]["group"] and by["svc12.local"]["pq_hybrid"] is False
