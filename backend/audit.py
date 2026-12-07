#!/usr/bin/env python3
"""Detection audit (the brief's "Discovery Audit"): scans a mock multi-service repo that contains hidden weak ciphers across
source, compiled binaries, container images, certificates and a live TLS endpoint, then compares the result with ground truth.
Usage: python backend/audit.py      (exit code 1 if anything in the testable ground truth is missed or a decoy is flagged)"""
import datetime as dt, io, os, socket, ssl, sys, tarfile, tempfile, threading, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from scanner_engine import perform_scan

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "audit_fixture")

# (layer, location contains, algorithm shown by the tool)
SOURCE = [
    ("LegacyPayment.java", a) for a in ("MD5", "DES", "RC4", "RSA-1024", "TLSv1.0")
] + [("auth_service.py", a) for a in ("SHA-1", "MD5", "RC4", "RSA-1024", "TLSv1.0")] + [
    ("gateway/main.go", a) for a in ("MD5", "DES", "RC4", "RSA-1024", "TLSv1.0")
] + [("crypt.cpp", a) for a in ("3DES", "MD5", "RC4", "RSA-1024")] + [
    ("nginx.conf", a) for a in ("TLSv1.0", "TLSv1.1", "RC4", "3DES")] + [("Dockerfile", "RSA-1024")]
BINARY = [("legacy_crypto.bin", a) for a in ("AES", "SHA-1", "DES", "3DES", "MD5", "RSA", "OpenSSL 1.0.2k (EOL)")] + [
    ("payments.tar!/", "MD5"), ("payments.tar!/", "SHA-1"), ("vendor-drop.zip!/", "3DES")]
CERTS = [("legacy.pem", "RSA-1024")]
DECOY_DIR = "safe-service"


def build_extras(tmp):
    key = rsa.generate_private_key(65537, 1024)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "legacy.internal")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=90)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    binary = (b"\x7fELF" + b"\0" * 60 + bytes.fromhex("637c777bf26b6fc53001672bfed7ab76") + b"\0" * 16
              + bytes.fromhex("0123456789abcdeffedcba9876543210f0e1d2c3") + b"\0" * 16
              + bytes([58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4]) + b"\0EVP_des_ede3_cbc\0MD5_Init\0"
              + bytes.fromhex("06092a864886f70d010101") + b"\0OpenSSL 1.0.2k  26 Jan 2017\0")
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as t:
        for n, d in (("app/old.py", b"import hashlib\nhashlib.md5(b'x')\n"), ("usr/lib/libold.so", b"\x7fELF" + b"\0" * 40 + bytes.fromhex("0123456789abcdeffedcba9876543210f0e1d2c3"))):
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    img = io.BytesIO()
    with tarfile.open(fileobj=img, mode="w") as t:
        for n, d in (("abc123/layer.tar", layer.getvalue()), ("manifest.json", b'[{"Layers":["abc123/layer.tar"]}]')):
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w") as z: z.writestr("lib/old_vendor.py", "from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC)\n")
    repo = io.BytesIO()
    with zipfile.ZipFile(repo, "w") as z:
        for dp, _, fns in os.walk(FIX):
            for fn in fns:
                p = os.path.join(dp, fn); z.write(p, "mock-multiservice/" + os.path.relpath(p, FIX).replace(os.sep, "/"))
    return [("mock-multiservice.zip", repo.getvalue()), ("legacy_crypto.bin", binary), ("payments.tar", img.getvalue()),
            ("vendor-drop.zip", nested.getvalue()), ("legacy.pem", pem)]


def start_tls_server():
    """Local TLS server. Offers TLS 1.0 + 3DES if this machine's OpenSSL can do that, so the legacy probes can be verified."""
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(9)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp()
    open(f"{d}/c.pem", "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(f"{d}/k.pem", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    legacy = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:3DES:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        legacy = False; ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    des3 = any("DES-CBC3" in c["name"] for c in ctx.get_ciphers())
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(64); port = srv.getsockname()[1]
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try: c, _ = srv.accept()
            except OSError: continue
            def h(c=c):
                try:
                    with ctx.wrap_socket(c, server_side=True) as s: s.recv(1)
                except Exception: pass
            threading.Thread(target=h, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return port, legacy, des3, lambda: (stop.set(), srv.close())


def run(verbose=True):
    tmp = tempfile.mkdtemp()
    port, legacy_possible, des3_possible, stop = start_tls_server()
    try:
        res = perform_scan(files=build_extras(tmp), hosts=[f"127.0.0.1:{port}"], ownership_rules="")
    finally:
        stop()
    found = {(f["layer"], f["location"], f["algorithm"]) for f in res["findings"]}
    has = lambda layer, loc, algo: any(l == layer and loc in p and a == algo for l, p, a in found)
    rows = []
    for layer, items in (("source", SOURCE), ("binary", BINARY + [("legacy_crypto.bin", "RSA")][:0]), ("source", CERTS)):
        for loc, algo in items:
            lay = "binary" if layer == "binary" else "source"
            ok = has(lay, loc, algo) or (loc.startswith(("payments.tar", "vendor-drop")) and any(loc in p and a == algo for _, p, a in found))
            rows.append((("certs" if items is CERTS else layer), loc, algo, ok, True))
    tls_expect = [("127.0.0.1", "RSA-2048", True), ("127.0.0.1", "TLSv1.3", True), ("127.0.0.1", "TLSv1.2", True)]
    if legacy_possible: tls_expect += [("127.0.0.1", "TLSv1.0", True)]
    if legacy_possible and des3_possible: tls_expect += [("127.0.0.1", "3DES", True)]
    for loc, algo, _ in tls_expect:
        rows.append(("tls", loc, algo, has("tls", loc, algo), True))
    decoys = [(p, a, s) for l, p, a in found for s in [next(f["severity"] for f in res["findings"] if (f["layer"], f["location"], f["algorithm"]) == (l, p, a))]
              if DECOY_DIR in p and s in ("CRITICAL", "HIGH", "MEDIUM")]
    summary = {}
    for layer, *_rest, ok, _ in [(r[0], r[1], r[2], r[3], r[4]) for r in rows]:
        a = summary.setdefault(layer, [0, 0]); a[1] += 1; a[0] += 1 if ok else 0
    missed = [r for r in rows if not r[3]]
    if verbose:
        print("CryptoBOM-Guard detection audit (ground truth: audit_fixture + generated binaries / images / certs / live TLS)\n")
        print(f"{'layer':8} {'detected':>9}  rate")
        for k, (ok, n) in summary.items(): print(f"{k:8} {ok:>4}/{n:<4}  {100 * ok // n}%")
        tot = sum(v[0] for v in summary.values()), sum(v[1] for v in summary.values())
        print(f"{'TOTAL':8} {tot[0]:>4}/{tot[1]:<4}  {100 * tot[0] // tot[1]}%")
        print(f"\nfalse positives on the safe decoy service (CRITICAL/HIGH/MEDIUM): {len(decoys)}")
        for d in decoys: print("   FALSE POSITIVE:", d)
        for r in missed: print("   MISSED:", r[:3])
        if not legacy_possible: print("\nnote: this machine's OpenSSL cannot serve TLS 1.0, so the legacy-TLS probe case was not testable here")
        if not des3_possible: print("note: this machine's OpenSSL has no 3DES cipher, so the weak-cipher probe case was not testable here")
        owners = {f["owner"] for f in res["findings"] if "LegacyPayment" in f["location"]}
        print(f"ownership resolved from CODEOWNERS for LegacyPayment.java: {owners}")
    return {"rows": rows, "missed": missed, "decoys": decoys, "summary": summary, "legacy_tls_testable": legacy_possible, "des3_testable": des3_possible, "result": res}


if __name__ == "__main__":
    out = run()
    sys.exit(1 if out["missed"] or out["decoys"] else 0)
