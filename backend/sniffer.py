"""Passive TLS fingerprinter: reads TLS handshakes from a pcap/pcapng file or live capture (scapy / libpcap / Npcap).
It parses ClientHello / ServerHello / Certificate / ServerKeyExchange and so reports the exact negotiated cipher suite,
protocol version and key-exchange group (including hybrid ML-KEM groups) without ever connecting to the server.
TLS 1.3 encrypts the certificate, so certificates are only visible for TLS <= 1.2 flows."""
import argparse, base64, binascii, io, json, os, shutil, subprocess, sys
from collections import defaultdict
from cryptography import x509
from rules import make_finding

CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC030: "ECDHE-RSA-AES256-GCM-SHA384", 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0x009C: "AES128-GCM-SHA256", 0x009D: "AES256-GCM-SHA384", 0x002F: "AES128-SHA", 0x0035: "AES256-SHA", 0x003C: "AES128-SHA256",
    0x003D: "AES256-SHA256", 0x000A: "DES-CBC3-SHA", 0x0009: "DES-CBC-SHA", 0x0005: "RC4-SHA", 0x0004: "RC4-MD5", 0x0003: "EXP-RC4-MD5",
    0x0001: "NULL-MD5", 0x0002: "NULL-SHA", 0xC013: "ECDHE-RSA-AES128-SHA", 0xC014: "ECDHE-RSA-AES256-SHA", 0xC009: "ECDHE-ECDSA-AES128-SHA",
    0xC00A: "ECDHE-ECDSA-AES256-SHA", 0x0033: "DHE-RSA-AES128-SHA", 0x0039: "DHE-RSA-AES256-SHA", 0x009E: "DHE-RSA-AES128-GCM-SHA256",
    0x009F: "DHE-RSA-AES256-GCM-SHA384", 0xC011: "ECDHE-RSA-RC4-SHA", 0xC012: "ECDHE-RSA-DES-CBC3-SHA",
}
GROUPS = {0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001E: "x448", 0x0100: "ffdhe2048",
          0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768",
          0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
VERSIONS = {0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
WEAK_WORDS = {"RC4": "RC4", "DES-CBC3": "3DES", "DES-CBC-": "DES", "NULL": "NULL-cipher", "EXP-": "EXPORT-cipher"}
MAX_STREAM = 256 * 1024


def _go_sniffer_path():
    configured = os.environ.get("CRYPTOBOM_GO_SNIFFER")
    return configured or shutil.which("cryptobom-go-sniffer")


def _run_go_sniffer(args, input_data=None, timeout=30):
    executable = _go_sniffer_path()
    if not executable: return None
    try:
        process = subprocess.run([executable, *args], input=input_data, capture_output=True,
                                 timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        raise RuntimeError(f"could not run Go TLS sniffer: {e}") from e
    if process.returncode:
        detail = process.stderr.decode("utf-8", "replace").strip() or f"exit code {process.returncode}"
        raise RuntimeError(f"Go TLS sniffer failed: {detail}")
    try:
        result = json.loads(process.stdout)
        if not isinstance(result, dict) or not isinstance(result.get("flows"), list):
            raise ValueError("unexpected capture result")
        for flow in result["flows"]:
            if not isinstance(flow, dict) or not isinstance(flow.get("certs", []), list):
                raise ValueError("unexpected flow result")
            flow["certs"] = [base64.b64decode(cert, validate=True) for cert in flow.get("certs", [])]
        return result
    except (ValueError, binascii.Error, TypeError) as e:
        raise RuntimeError(f"Go TLS sniffer returned invalid JSON: {e}") from e


def _u16(b, o): return (b[o] << 8) | b[o + 1]
def _grease(v): return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def parse_stream(buf):
    """Handshake messages from the plaintext handshake records at the start of a TCP byte stream."""
    hs, off = b"", 0
    while off + 5 <= len(buf):
        if buf[off] != 22 or buf[off + 1] != 3: break          # CCS / alert / application data / not TLS: stop
        ln = _u16(buf, off + 3)
        hs += buf[off + 5: off + 5 + ln]
        if off + 5 + ln > len(buf): break
        off += 5 + ln
    msgs, i = [], 0
    while i + 4 <= len(hs):
        l = int.from_bytes(hs[i + 1: i + 4], "big")
        if i + 4 + l > len(hs): break
        msgs.append((hs[i], hs[i + 4: i + 4 + l])); i += 4 + l
    return msgs


def _exts(b, o):
    d = {}
    if o + 2 > len(b): return d
    end = min(o + 2 + _u16(b, o), len(b)); o += 2
    while o + 4 <= end:
        t, l = _u16(b, o), _u16(b, o + 2)
        d[t] = b[o + 4: o + 4 + l]; o += 4 + l
    return d


def parse_client_hello(b):
    o = 34; o += 1 + b[o]
    cl = _u16(b, o); o += 2
    ciphers = [c for c in (_u16(b, o + i) for i in range(0, cl, 2)) if not _grease(c)]
    o += cl; o += 1 + b[o]
    ex = _exts(b, o)
    sni = None
    if 0 in ex and len(ex[0]) > 5: sni = ex[0][5: 5 + _u16(ex[0], 3)].decode("ascii", "replace")
    groups = [g for g in (_u16(ex[10], 2 + i) for i in range(0, _u16(ex[10], 0), 2)) if not _grease(g)] if 10 in ex else []
    shares, vers = [], []
    if 51 in ex:
        p, end = 2, 2 + _u16(ex[51], 0)
        while p + 4 <= end:
            shares.append(_u16(ex[51], p)); p += 4 + _u16(ex[51], p + 2)
    if 43 in ex: vers = [v for v in (_u16(ex[43], 1 + i) for i in range(0, ex[43][0], 2)) if not _grease(v)]
    return {"sni": sni, "ciphers": ciphers, "groups": groups, "key_shares": [g for g in shares if not _grease(g)], "versions": vers}


def parse_server_hello(b):
    o = 34; o += 1 + b[o]
    cipher = _u16(b, o); o += 3
    ex = _exts(b, o)
    ver = _u16(ex[43], 0) if 43 in ex else _u16(b, 0)
    group = _u16(ex[51], 0) if 51 in ex and len(ex[51]) >= 2 else None
    return {"version": ver, "cipher": cipher, "group": group}


def parse_certificates(b):
    certs, total = [], int.from_bytes(b[:3], "big"); o = 3
    while o + 3 <= min(len(b), 3 + total):
        l = int.from_bytes(b[o: o + 3], "big"); certs.append(b[o + 3: o + 3 + l]); o += 3 + l
    return certs


def assemble(parts):
    parts = sorted(parts, key=lambda p: p[0])
    base, buf = parts[0][0], bytearray()
    for seq, pl in parts:
        off = seq - base
        if off > len(buf): break                       # missing segment: stop at the gap
        if off + len(pl) > len(buf): buf += pl[len(buf) - off:]
    return bytes(buf)


class Analyzer:
    def __init__(self):
        self.streams = defaultdict(list)
        self.size = defaultdict(int)
        self.packets = 0

    def feed(self, pkt):
        from scapy.layers.inet import IP, TCP
        from scapy.layers.inet6 import IPv6
        if not pkt.haslayer(TCP): return
        ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6] if pkt.haslayer(IPv6) else None
        if ip is None: return
        tcp = pkt[TCP]; payload = bytes(tcp.payload)
        if not payload: return
        key = (ip.src, tcp.sport, ip.dst, tcp.dport)
        if self.size[key] >= MAX_STREAM: return
        if not self.streams[key] and not (payload[0] == 22 and payload[1] == 3): del self.streams[key]; self.size[key] = MAX_STREAM; return
        self.streams[key].append((tcp.seq, payload)); self.size[key] += len(payload); self.packets += 1

    def results(self):
        clients, servers = {}, {}
        for (src, sp, dst, dp), parts in self.streams.items():
            try: msgs = parse_stream(assemble(parts))
            except Exception: continue
            if not msgs: continue
            if msgs[0][0] == 1: clients[(src, sp, dst, dp)] = msgs
            elif msgs[0][0] == 2: servers[(src, sp, dst, dp)] = msgs
        flows = []
        for (src, sp, dst, dp), msgs in servers.items():
            try: sh = parse_server_hello(msgs[0][1])
            except Exception: continue
            ch = None
            if (dst, dp, src, sp) in clients:
                try: ch = parse_client_hello(clients[(dst, dp, src, sp)][0][1])
                except Exception: pass
            group, certs = sh["group"], []
            for t, body in msgs[1:]:
                if t == 11: certs = parse_certificates(body)
                if t == 12 and body and body[0] == 3 and len(body) >= 3 and group is None: group = _u16(body, 1)
            flows.append({"server": src, "port": sp, "client": dst, "sni": ch["sni"] if ch else None, "hello": sh, "client_hello": ch,
                          "group": group, "certs": certs})
        return flows


def analyze_flows(ctx, flows, label=""):
    from scanner_engine import _cipher_algos, _group_algo, _add_cert
    seen = {}
    for fl in flows:
        sh = fl["hello"]
        ver = VERSIONS.get(sh["version"], f"0x{sh['version']:04x}")
        cname = CIPHERS.get(sh["cipher"], f"0x{sh['cipher']:04x}")
        gname = GROUPS.get(fl["group"], f"0x{fl['group']:04x}") if fl["group"] is not None else None
        loc = f"{fl['sni'] or fl['server']}:{fl['port']}"
        k = (loc, ver, cname, gname)
        if k in seen: seen[k]["count"] += 1; continue
        offers = {}
        ch = fl["client_hello"]
        if ch:
            names = [CIPHERS.get(c, "") for c in ch["ciphers"]]
            for word, algo in WEAK_WORDS.items():
                if any(word in n for n in names): offers[algo] = True
            offers_hybrid = any(GROUPS.get(g, "").find("MLKEM") >= 0 or "Kyber" in GROUPS.get(g, "") for g in ch["key_shares"] + ch["groups"])
        else:
            offers_hybrid = None
        ev = f"[passive{' ' + label if label else ''}] {ver} {cname}" + (f", group {gname}" if gname else "")
        meta = {"passive": True}
        if ver in ("SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
            ctx.add(make_finding("tls", loc, ver, None, None, ev, meta))
        kex, bulk, mac = _cipher_algos(ver, cname) if cname[0] != "0" else ([], None, None)
        if gname:
            a, s = _group_algo(gname)
            ctx.add(make_finding("tls", loc, a, None, s, ev, {**meta, "group": gname}))
        for kx in kex:
            if not gname or kx == "RSA": ctx.add(make_finding("tls", loc, kx, None, None, ev, meta))
        for a in (bulk, mac):
            if a: ctx.add(make_finding("tls", loc, a, None, None, ev, meta))
        for der in fl["certs"]:
            try: _add_cert(ctx, "tls", loc, x509.load_der_x509_certificate(der))
            except Exception as e: ctx.warnings.append(f"{loc}: certificate parse failed: {e}")
        rec = {"host": fl["sni"] or fl["server"], "port": fl["port"], "location": loc, "reachable": True, "passive": True, "error": None,
               "negotiated": {"version": ver, "cipher": cname, "bits": None}, "versions": {ver: True}, "weak_ciphers": {k: True for k in offers},
               "group": gname, "pq_hybrid": bool(gname and ("MLKEM" in gname or "Kyber" in gname)), "client_offers_hybrid": offers_hybrid,
               "openssl_cli": None, "trusted": None, "trust_error": None, "certificates": [], "count": 1}
        seen[k] = rec; ctx.tls_flows.append(rec)


def analyze_pcap_bytes(ctx, path, data):
    try:
        result = _run_go_sniffer(["pcap"], input_data=data)
    except RuntimeError as e:
        ctx.warnings.append(f"{path}: {e}; falling back to Scapy")
        result = None
    if result is not None:
        flows = result["flows"]
        if not flows: ctx.warnings.append(f"{path}: no TLS server handshakes found in {result.get('packets', 0)} candidate packets")
        analyze_flows(ctx, flows, path)
        return
    try:
        from scapy.utils import PcapReader
        import scapy.layers.l2, scapy.layers.inet, scapy.layers.inet6      # register Ether/IP/TCP dissectors (needed for DLT 1)
    except ImportError:
        ctx.warnings.append(f"{path}: scapy is not installed, cannot read capture files"); return
    an = Analyzer()
    try:
        for pkt in PcapReader(io.BytesIO(data)): an.feed(pkt)
    except Exception as e:
        ctx.warnings.append(f"{path}: capture read stopped early: {e}")
    flows = an.results()
    if not flows: ctx.warnings.append(f"{path}: no TLS server handshakes found in {an.packets} candidate packets")
    analyze_flows(ctx, flows, path)


def list_interfaces():
    from scapy.all import conf, get_if_list
    try:
        return [{"name": i.network_name if hasattr(i, "network_name") else i.name, "description": getattr(i, "description", "") or i.name}
                for i in conf.ifaces.values()]
    except Exception:
        return [{"name": n, "description": n} for n in get_if_list()]


def capture(ctx, interface=None, seconds=20, bpf="tcp", max_packets=500000):
    seconds = max(1, min(int(seconds), 300))
    args = ["live", "--seconds", str(seconds), "--filter", bpf, "--max-packets", str(max_packets)]
    if interface: args.extend(["--interface", interface])
    try:
        result = _run_go_sniffer(args, timeout=seconds + 10)
    except RuntimeError as e:
        ctx.warnings.append(f"Go live capture failed; falling back to Scapy: {e}")
        result = None
    if result is not None:
        flows = result["flows"]
        if not flows: ctx.warnings.append(f"capture: no TLS handshakes seen in {seconds}s ({result.get('packets', 0)} packets). Open some HTTPS sites during the capture.")
        analyze_flows(ctx, flows, "live")
        return {"packets": result.get("packets", 0), "flows": len(flows), "seconds": seconds}
    from scapy.all import sniff
    an = Analyzer()
    kw = dict(prn=an.feed, store=False, timeout=seconds, count=max_packets)
    if interface: kw["iface"] = interface
    try:
        try: sniff(filter=bpf, **kw)
        except Exception as e:
            if isinstance(e, PermissionError): raise
            sniff(**kw)                                  # no libpcap BPF support: filter in Python instead
    except PermissionError:
        raise RuntimeError("Packet capture needs administrator/root rights (Windows: install Npcap and start VS Code as Administrator; Linux: run with sudo or grant CAP_NET_RAW).")
    except OSError as e:
        raise RuntimeError(f"Packet capture failed: {e}. On Windows install Npcap (https://npcap.com) and run as Administrator.")
    flows = an.results()
    if not flows: ctx.warnings.append(f"capture: no TLS handshakes seen in {seconds}s ({an.packets} packets). Open some HTTPS sites during the capture.")
    analyze_flows(ctx, flows, "live")
    return {"packets": an.packets, "flows": len(flows), "seconds": seconds}


if __name__ == "__main__":
    from scanner_engine import ScanCtx
    ap = argparse.ArgumentParser(description="Passive TLS fingerprinting")
    ap.add_argument("--pcap"); ap.add_argument("--iface"); ap.add_argument("--seconds", type=int, default=20)
    a = ap.parse_args(); c = ScanCtx()
    if a.pcap: analyze_pcap_bytes(c, a.pcap, open(a.pcap, "rb").read())
    else: print(capture(c, a.iface, a.seconds), file=sys.stderr)
    print(json.dumps({"tls": c.tls_flows, "findings": [{k: f[k] for k in ("location", "algorithm", "severity")} for f in c.findings], "warnings": c.warnings}, indent=2))
