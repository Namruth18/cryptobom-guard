"""Honest self-diagnosis: which capabilities actually work on THIS machine right now."""
import importlib, json, os, re, shutil, subprocess, sys


def _run(cmd):
    try: return subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except Exception: return None


def _admin():
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception: return False


def checks():
    out = []
    add = lambda id, label, ok, detail, needed_for="": out.append({"id": id, "label": label, "ok": bool(ok), "detail": detail, "needed_for": needed_for})
    add("python", "Python", True, sys.version.split()[0])
    from scanner_engine import _rust_ast_matches
    try:
        _rust_ast_matches("python", 'import hashlib\nhashlib.md5(b"x")')
        add("tree-sitter-rust", "Rust Tree-sitter parser (Python, Java, Go, C/C++, Rust)", True, "parser built and responding", "source scanning")
    except (OSError, RuntimeError, ValueError) as e:
        add("tree-sitter-rust", "Rust Tree-sitter parser (Python, Java, Go, C/C++, Rust)", False, str(e)[:80], "source scanning")
    try:
        import cyclonedx.validation.json  # noqa
        add("cyclonedx", "CycloneDX 1.6 schema validator", True, "bundled schemas", "CBOM validation")
    except Exception as e: add("cyclonedx", "CycloneDX 1.6 schema validator", False, str(e)[:80], "CBOM validation")
    pcap = False
    try:
        import scapy; v = scapy.__version__
        try:
            from scapy.config import conf; pcap = bool(getattr(conf, "use_pcap", False))
        except Exception: pcap = False
        add("scapy", "Packet-capture library (scapy)", True, f"scapy {v}; fallback available", "passive TLS fallback")
    except Exception as e:
        add("scapy", "Packet-capture library (scapy)", False, str(e)[:80], "passive TLS fallback")
    go_sniffer = os.environ.get("CRYPTOBOM_GO_SNIFFER") or shutil.which("cryptobom-go-sniffer")
    go_live = False
    if go_sniffer:
        result = _run([go_sniffer, "check"])
        try:
            info = json.loads(result.stdout) if result and result.returncode == 0 else {}
            go_live = info.get("status") == "ok" and bool(info.get("live_capture"))
            add("go-sniffer", "Go TLS fingerprinter (gopacket)", info.get("status") == "ok",
                "PCAP/PCAPNG parser ready" + ("; libpcap live capture ready" if go_live else "; file parsing only"), "passive TLS fingerprinting")
        except (AttributeError, TypeError, ValueError) as e:
            add("go-sniffer", "Go TLS fingerprinter (gopacket)", False, str(e)[:80], "passive TLS fingerprinting")
    else:
        add("go-sniffer", "Go TLS fingerprinter (gopacket)", False, "not built or not found on PATH", "passive TLS fingerprinting")
    live_backends = []
    if pcap: live_backends.append("Scapy libpcap/Npcap")
    if go_live: live_backends.append("Go libpcap")
    add("capture", "Live packet capture", bool(live_backends) and _admin(),
        (", ".join(live_backends) if live_backends else "libpcap/Npcap not found") + "; " +
        ("administrator/root" if _admin() else "not administrator/root"), "live passive capture")
    o = shutil.which("openssl"); ver = None
    if o:
        r = _run([o, "version"]); m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", r.stdout if r else "")
        ver = tuple(map(int, m.groups())) if m else None
    add("openssl", "OpenSSL CLI >= 3.5 (definitive hybrid-PQC check on live hosts)", ver is not None and ver >= (3, 5, 0),
        ("OpenSSL " + ".".join(map(str, ver))) if ver else "not found", "hybrid PQC detection when scanning live hosts (pcap analysis does not need it)")
    for tool, why in (("git", "repository scanning, CI gate"), ("kubectl", "Kubernetes scanning"), ("docker", "deep image scanning")):
        p = shutil.which(tool); add(tool, f"{tool} CLI", p, p or "not found on PATH", why)
    try:
        import history; os.makedirs(os.path.dirname(history.DB), exist_ok=True)
        history._conn().close(); add("history", "Scan history database", True, history.DB, "progress tracking")
    except Exception as e: add("history", "Scan history database", False, str(e)[:80], "progress tracking")
    add("block-private", "Private-address probing", True, "blocked" if os.environ.get("CRYPTOBOM_BLOCK_PRIVATE") == "1" else "allowed (set CRYPTOBOM_BLOCK_PRIVATE=1 to block)", "")
    return out
