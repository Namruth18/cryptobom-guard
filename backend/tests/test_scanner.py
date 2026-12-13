import datetime as dt, io, os, socket, ssl, sys, tarfile, threading, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from scanner_engine import ScanCtx, scan_bytes, scan_tls_host, perform_scan
from rules import dedupe, summarize, gate_evaluate


def scan(name, data):
    c = ScanCtx(); scan_bytes(c, name, data if isinstance(data, bytes) else data.encode()); return dedupe(c.findings), c


def algos(fs): return {f["algorithm"] for f in fs}


def test_python_ast():
    fs, _ = scan("a.py", '''import hashlib, ssl
from Crypto.Cipher import DES
from cryptography.hazmat.primitives.asymmetric import rsa, ec
h = hashlib.md5(b"x")
k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
c = ec.generate_private_key(ec.SECP256R1())
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
good = hashlib.sha256(b"y")
''')
    a = algos(fs)
    assert {"MD5", "DES", "RSA-1024", "TLSv1.0", "SHA-256"} <= a
    assert any(f["algorithm"] == "RSA-1024" and f["severity"] == "CRITICAL" and f["line"] == 5 for f in fs)
    assert any(f["base_algorithm"] == "ECC" and f["key_size"] == 256 for f in fs)


def test_rust_source_tree_sitter():
    fs, ctx = scan("crypto.rs", '''use openssl::rsa::Rsa;
fn crypto() {
    let cipher = "DES/ECB/PKCS5Padding";
    let digest = "SHA1withRSA";
    let _key = Rsa::generate(1024);
    // MD5 in a comment must not be reported
}
''')
    a = algos(fs)
    assert {"DES", "AES-ECB", "SHA-1", "RSA-1024"} <= a
    assert not any(f["algorithm"] == "MD5" for f in fs)
    assert not any("Rust Tree-sitter scanner unavailable" in warning for warning in ctx.warnings)


def test_java():
    fs, _ = scan("L.java", '''class L { void f() throws Exception {
 MessageDigest.getInstance("MD5");
 Cipher.getInstance("DES/ECB/PKCS5Padding");
 KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024);
 Signature.getInstance("SHA1withRSA");
 System.out.println("Using RSA key for fun");
}}''')
    a = algos(fs)
    assert {"MD5", "DES", "AES-ECB", "RSA-1024", "SHA-1"} <= a
    assert all(f["line"] for f in fs)


def test_go_and_cpp():
    fs, _ = scan("m.go", 'package main\nimport ("crypto/md5"; "crypto/des"; "crypto/rsa")\nfunc f(){ rsa.GenerateKey(rand.Reader, 1024); des.NewCipher(k) }')
    assert {"MD5", "DES", "RSA-1024"} <= algos(fs)
    fs, _ = scan("c.cpp", '#include <openssl/md5.h>\nvoid f(){ EVP_des_cbc(); MD5_Init(&c); RC4_set_key(k,1,d); }')
    assert {"MD5", "DES", "RC4"} <= algos(fs)


def test_config_files():
    fs, _ = scan("nginx.conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ciphers HIGH:!aNULL:!MD5:RC4-SHA;\n# ssl_protocols SSLv3;\n")
    a = algos(fs)
    assert "TLSv1.0" in a and "TLSv1.1" in a and "RC4" in a and "MD5" not in a and "SSLv3" not in a and "TLSv1.2" not in a
    fs, _ = scan("Dockerfile", "FROM alpine\nRUN openssl genrsa -out k.pem 1024\n")
    assert "RSA-1024" in algos(fs)


def make_cert(bits=1024, hash_=hashes.SHA256()):
    key = rsa.generate_private_key(65537, bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hash_))
    return key, cert


def test_pem_and_der():
    key, cert = make_cert(1024)
    pem = cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    fs, c = scan("bundle.pem", pem)
    assert any(f["algorithm"] == "RSA-1024" and f["severity"] == "CRITICAL" for f in fs)
    assert any(f["meta"].get("secret") for f in fs)
    assert len(c.certificates) == 1 and c.certificates[0]["key_size"] == 1024
    fs, c = scan("x.der", cert.public_bytes(serialization.Encoding.DER))
    assert len(c.certificates) == 1


def test_binary_signatures():
    blob = b"\x7fELF" + b"\0" * 64 + bytes.fromhex("637c777bf26b6fc53001672bfed7ab76") + b"\0" * 32 + \
        bytes.fromhex("0123456789abcdeffedcba9876543210f0e1d2c3") + b"\0EVP_des_ede3_cbc\0MD5_Init\0RSA_generate_key_ex\0" + \
        bytes.fromhex("06092a864886f70d010101") + b"\0OpenSSL 1.0.2k  26 Jan 2017\0X25519MLKEM768"
    fs, _ = scan("legacy_crypto.bin", blob)
    a = algos(fs)
    assert {"AES", "SHA-1", "3DES", "MD5", "RSA"} <= a
    assert any("OpenSSL 1.0.2" in f["algorithm"] and f["severity"] == "HIGH" for f in fs)


def test_archives_and_docker():
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as t:
        d = b'hashlib.md5(b"x")'; ti = tarfile.TarInfo("app/x.py"); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode="w") as t:
        for n, d in (("abc/layer.tar", inner.getvalue()), ("manifest.json", b'[{"Layers":["abc/layer.tar"]}]')):
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    fs, _ = scan("image.tar", outer.getvalue())
    assert any(f["algorithm"] == "MD5" and f["location"] == "image.tar!/abc/layer.tar!/app/x.py" for f in fs)
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf: zf.writestr("src/a.py", "import hashlib\nhashlib.sha1(b'')")
    fs, _ = scan("src.zip", z.getvalue())
    assert "SHA-1" in algos(fs)


def test_scoring_and_gate():
    fs, _ = scan("a.py", "import hashlib\nhashlib.md5(b'')\nhashlib.sha256(b'')")
    s = summarize(fs)
    assert s["counts"]["CRITICAL"] == 1 and 0 <= s["quantum_readiness_score"] <= 100
    assert gate_evaluate(fs)["status"] == "FAILED" and gate_evaluate(fs, ["NONE"])["status"] == "PASSED"
    assert summarize([])["quantum_readiness_score"] is None


@pytest.fixture
def tls_server():
    key, cert = make_cert(2048)
    import tempfile
    d = tempfile.mkdtemp()
    open(f"{d}/c.pem", "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(f"{d}/k.pem", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(32); port = srv.getsockname()[1]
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
    yield port
    stop.set(); srv.close()


def test_live_tls(tls_server):
    res, ctx = scan_tls_host(f"127.0.0.1:{tls_server}")
    assert res["reachable"] and res["negotiated"]["version"] in ("TLSv1.2", "TLSv1.3")
    assert res["versions"]["TLSv1.0"] in (False, None) and res["versions"]["TLSv1.1"] in (False, None)
    assert res["versions"]["TLSv1.3"] is True and res["trusted"] is False
    assert any(f["algorithm"] == "RSA-2048" and f["layer"] == "tls" for f in ctx.findings)
    assert res["certificates"] and res["certificates"][0]["key_size"] == 2048


def test_tls_unreachable_and_bad_host():
    res, _ = scan_tls_host("127.0.0.1:1")
    assert not res["reachable"] and res["error"]
    with pytest.raises(ValueError): scan_tls_host("bad host;rm -rf /")


def test_noise_is_filtered():
    from scanner_engine import ScanCtx, scan_bytes
    import io, zipfile
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("app/main.py", "import hashlib\nhashlib.md5(b'x')\n")
        zf.writestr("app/node_modules/lib/crypto.d.ts", "const SSL_OP_NO_SSLv2: number;\nconst X = MD5_Init;")
        zf.writestr("app/node_modules/lib/index.js", 'var a = require("md5"); hashlib.md5(x)')
        zf.writestr("app/web/bundle.js", 'var R = "data:application/octet-stream;base64,' + "AGFzbQEAAAAB9QZxRc2YAJ/fwBgA39/fwF" * 5 + '"; // md5 here is only a comment\nvar ok = 1;')
        zf.writestr("app/web/app.js", "const o = { secureOptions: constants.SSL_OP_NO_SSLv3 | constants.SSL_OP_NO_TLSv1 };")
    c = ScanCtx(); scan_bytes(c, "p.zip", z.getvalue())
    locs = {(f["location"], f["algorithm"]) for f in dedupe(c.findings)}
    assert ("p.zip!/app/main.py", "MD5") in locs
    assert not any("node_modules" in l for l, _ in locs) and c.ignored >= 2
    assert not any("web/" in l for l, _ in locs), locs          # no false alarms from data blobs / NO_ constants
    c = ScanCtx(); c.include_deps = True; scan_bytes(c, "p.zip", z.getvalue())
    assert any("node_modules" in f["location"] for f in c.findings)   # opt-in works


def test_tree_sitter_comments_ignored():
    fs, _ = scan("A.java", '// MessageDigest.getInstance("MD5");\n/* DES */\nclass A { void f(){ MessageDigest.getInstance("SHA-256"); } }')
    assert algos(fs) == {"SHA-256"}
