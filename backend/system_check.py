"""Honest self-diagnosis: which capabilities actually work on THIS machine right now."""
import importlib, os, re, shutil, subprocess, sys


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
    try:
        import scapy; v = scapy.__version__
        try:
            from scapy.config import conf; pcap = bool(getattr(conf, "use_pcap", False))
        except Exception: pcap = False
        add("scapy", "Packet-capture library (scapy)", True, f"scapy {v}; pcap files readable", "passive TLS from .pcap files")
        add("capture", "Live packet capture", pcap and _admin(), ("libpcap/Npcap " + ("found" if pcap else "NOT found (install Npcap on Windows)")) + "; " + ("administrator/root" if _admin() else "not administrator/root"), "live passive capture")
    except Exception as e:
        add("scapy", "Packet-capture library (scapy)", False, str(e)[:80], "passive TLS")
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
