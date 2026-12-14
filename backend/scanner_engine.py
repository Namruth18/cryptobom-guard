"""Multi-layer scanner: source ASTs, configs, certificates, compiled binaries,
archives / Docker images and live TLS endpoints."""
import ast, fnmatch, concurrent.futures as cf, datetime as dt, importlib, io, ipaddress, json, os, re, shutil
import socket, ssl, struct, subprocess, tarfile, tempfile, warnings, zipfile
import threading
import pefile
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa, x25519, dh
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from rules import (algos_from_identifier, string_algos, find_key_size, find_aes_size, make_finding, dedupe)

MAX_FILE = int(os.environ.get("CRYPTOBOM_MAX_FILE_MB", "128")) * 1024 * 1024
MAX_EXPANDED = int(os.environ.get("CRYPTOBOM_MAX_EXPANDED_MB", "2048")) * 1024 * 1024
SKIP_DIRS = {".git", "venv", ".venv", "__pycache__", ".idea", ".vscode", ".tox", ".mypy_cache", ".dart_tool", ".gradle", "__MACOSX"}
DEP_DIRS = {"node_modules", "vendor", "site-packages", "bower_components", "Pods"}   # third-party code; opt-in
SKIP_SUFFIXES = (".d.ts", ".min.js", ".map", ".lock", "package-lock.json", "yarn.lock", ".svg", ".png", ".jpg", ".woff", ".woff2")
PCAP_EXT = {".pcap", ".pcapng", ".cap"}
TS_LANG = {".java": "java", ".go": "go", ".c": "cpp", ".h": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
           ".hpp": "cpp", ".hh": "cpp"}
RUST_AST_LANG = {".py": "python", **TS_LANG, ".rs": "rust"}
LEX_EXT = {".js", ".ts", ".jsx", ".tsx", ".cs", ".rb", ".php", ".kt", ".swift", ".scala", ".m", ".mm"}
CONFIG_EXT = {".conf", ".cnf", ".cfg", ".ini", ".properties", ".yml", ".yaml", ".toml", ".sh", ".env", ".tf"}
PEM_EXT = {".pem", ".crt", ".cer", ".key", ".pub", ".csr"}
ARCHIVE_EXT = {".zip", ".jar", ".war", ".whl", ".tar", ".tgz", ".gz", ".tar.gz"}
MANIFESTS = {"requirements.txt", "pipfile", "pyproject.toml", "go.mod", "pom.xml", "package.json", "build.gradle"}


class ScanCtx:
    def __init__(self):
        self.findings, self.certificates, self.libraries, self.warnings = [], [], [], []
        self.files = 0
        self.expanded = 0
        self.ignored = 0
        self.include_deps = False
        self.max_file = MAX_FILE
        self.ignore_globs = []
        self.codeowners = None
        self.codeowners_prefix = ""
        self.tls_flows = []

    def warn_big(self, path, size):
        if sum("exceeds the" in w for w in self.warnings) < 20:
            self.warnings.append(f"{path}: skipped ({size // 1048576} MB exceeds the {self.max_file // 1048576} MB limit)")

    def skipped(self, path):
        segs = path.replace("!/", "/").split("/")
        low = path.lower()
        if any(s in SKIP_DIRS for s in segs[:-1]) or low.endswith(SKIP_SUFFIXES): return True
        if self.ignore_globs:
            norm = path.replace("!/", "/")
            for g in self.ignore_globs:
                gs = [g] if not g.endswith("/") else [g + "*", "*/" + g + "*"]
                if any(fnmatch.fnmatch(norm, x) or fnmatch.fnmatch(os.path.basename(norm), x) for x in gs): return True
        return (not self.include_deps) and any(s in DEP_DIRS for s in segs[:-1])

    def add(self, f):
        self.findings.append(f)


# ------------------------------------------------------------------ source
_TS = {}
_RUST_SCANNER_LOCK = threading.Lock()
_RUST_SCANNER_PROCESS = None


def _rust_scanner_command():
    configured = os.environ.get("CRYPTOBOM_RUST_SCANNER")
    if configured:
        return [configured]
    crate = os.path.join(os.path.dirname(__file__), "rust-scanner")
    binary = "cryptobom-rust-scanner.exe" if os.name == "nt" else "cryptobom-rust-scanner"
    for profile in ("release", "debug"):
        candidate = os.path.join(crate, "target", profile, binary)
        if os.path.isfile(candidate):
            return [candidate]
    cargo = shutil.which("cargo")
    if cargo:
        return [cargo, "run", "--quiet", "--release", "--manifest-path", os.path.join(crate, "Cargo.toml"), "--"]
    return None


def _rust_scanner_stop():
    global _RUST_SCANNER_PROCESS
    with _RUST_SCANNER_LOCK:
        process, _RUST_SCANNER_PROCESS = _RUST_SCANNER_PROCESS, None
        if process and process.poll() is None:
            process.stdin.close()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


import atexit
atexit.register(_rust_scanner_stop)


def _rust_ast_matches(language, text):
    global _RUST_SCANNER_PROCESS
    with _RUST_SCANNER_LOCK:
        if _RUST_SCANNER_PROCESS is None or _RUST_SCANNER_PROCESS.poll() is not None:
            command = _rust_scanner_command()
            if command is None:
                raise RuntimeError("Rust scanner is not built and cargo is unavailable")
            _RUST_SCANNER_PROCESS = subprocess.Popen(
                command, cwd=os.path.join(os.path.dirname(__file__), "rust-scanner"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", bufsize=1,
            )
        process = _RUST_SCANNER_PROCESS
        process.stdin.write(json.dumps({"language": language, "source": text}) + "\n")
        process.stdin.flush()
        line = process.stdout.readline()
        if not line:
            error = process.stderr.readline().strip() if process.stderr else ""
            _RUST_SCANNER_PROCESS = None
            raise RuntimeError(error or "Rust scanner exited without a response")
        response = json.loads(line)
        if response.get("error"):
            raise RuntimeError(response["error"])
        return response["matches"]


def _string_content(raw):
    text = raw.strip()
    start = next((i for i, char in enumerate(text) if char in ("'", '"', "`")), None)
    if start is None:
        return text
    quote = text[start]
    delimiter = quote * 3 if text.startswith(quote * 3, start) else quote
    if len(text) >= start + len(delimiter) * 2 and text.endswith(delimiter):
        return text[start + len(delimiter):-len(delimiter)]
    return text


def _scan_rust_ast(ctx, path, data, language):
    text = data.decode("utf-8", "replace")
    try:
        matches = _rust_ast_matches(language, text)
    except (OSError, RuntimeError, json.JSONDecodeError) as e:
        ctx.warnings.append(f"{path}: Rust Tree-sitter scanner unavailable ({e}); using legacy parser")
        if language == "python":
            return _scan_python(ctx, path, text)
        if language in ("java", "go", "cpp"):
            return _scan_treesitter(ctx, path, data, language)
        return _scan_lexical(ctx, path, text)
    lines = text.splitlines()
    for match in matches:
        line = match["line"]
        value = _string_content(match["text"]) if match["is_string"] else match["text"]
        algorithms = string_algos(value) if match["is_string"] else algos_from_identifier(value)
        for algo in algorithms:
            _emit(ctx, "source", path, algo, line, lines, value)


def _ts_parser(lang):
    if lang not in _TS:
        try:
            from tree_sitter import Language, Parser
            mod = importlib.import_module({"java": "tree_sitter_java", "go": "tree_sitter_go", "cpp": "tree_sitter_cpp"}[lang])
            _TS[lang] = Parser(Language(mod.language()))
        except Exception:
            _TS[lang] = None
    return _TS[lang]


def _emit(ctx, layer, path, algo, line, lines, ident=""):
    window = "\n".join(lines[max(0, line - 2): line + 6]) if line else ""
    size = None
    ev = lines[line - 1].strip() if line and line <= len(lines) else ""
    is_import = ev.startswith(("import ", "from ", "#include", "using ")) 
    if is_import: window = ""
    if algo in ("RSA", "DSA", "DH"): size = find_key_size(window)
    elif algo in ("ECC", "ECDSA", "ECDH"):
        m = re.search(r"(?:secp|prime|[pP]-?)(256|384|521)", ident + " " + ev); size = int(m.group(1)) if m else None
    elif algo == "AES": size = find_aes_size(window)
    ctx.add(make_finding(layer, path, algo, line, size, ev))


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr); node = node.value
    if isinstance(node, ast.Name): parts.append(node.id)
    return ".".join(reversed(parts))


def _scan_python(ctx, path, text):
    lines = text.splitlines()
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return _scan_lexical(ctx, path, text)
    for n in ast.walk(tree):
        line = getattr(n, "lineno", None)
        hits = []
        if isinstance(n, ast.Attribute):
            d = _dotted(n)
            if d: hits = [(a, d) for a in algos_from_identifier(d)]
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            hits = [(a, "") for a in string_algos(n.value)]
        elif isinstance(n, ast.ImportFrom) and n.module:
            for al in n.names:
                d = f"{n.module}.{al.name}"; hits += [(a, d) for a in algos_from_identifier(d)]
        elif isinstance(n, ast.Import):
            for al in n.names: hits += [(a, al.name) for a in algos_from_identifier(al.name)]
        for a, ident in hits:
            _emit(ctx, "source", path, a, line, lines, ident)


_QUAL = {"selector_expression", "field_expression", "scoped_identifier", "qualified_identifier", "member_expression"}
_IDENT = {"identifier", "field_identifier", "type_identifier", "package_identifier"}
_STR = {"string_literal", "interpreted_string_literal", "raw_string_literal", "system_lib_string"}


def _scan_treesitter(ctx, path, data, lang):
    p = _ts_parser(lang)
    text = data.decode("utf-8", "replace")
    if p is None:
        return _scan_lexical(ctx, path, text)
    lines = text.splitlines()
    tree = p.parse(data)
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        line = n.start_point[0] + 1
        if n.type in ("comment", "line_comment", "block_comment"):
            continue
        if n.type in _STR:
            s = data[n.start_byte:n.end_byte].decode("utf-8", "replace").strip('"`')
            for a in string_algos(s): _emit(ctx, "source", path, a, line, lines, s)
            continue
        if n.type in _IDENT:
            par = n.parent
            txt = n.text.decode("utf-8", "replace")
            if par is not None and par.type in _QUAL and (par.end_byte - par.start_byte) < 80:
                txt = data[par.start_byte:par.end_byte].decode("utf-8", "replace")
            for a in algos_from_identifier(txt): _emit(ctx, "source", path, a, line, lines, txt)
            continue
        stack.extend(n.children)


_STR_RE = re.compile(r"\"([^\"\\\n]{1,48})\"|'([^'\\\n]{1,48})'")
_ID_RE = re.compile(r"[A-Za-z_][\w.]{2,}")


def _scan_lexical(ctx, path, text):
    lines = text.splitlines()
    for i, ln in enumerate(lines, 1):
        if len(ln) > 400: continue                      # minified bundles / embedded data
        s = ln.lstrip()
        if s.startswith(("//", "#", "*", "/*")): continue
        for m in _STR_RE.finditer(ln):
            for a in string_algos(m.group(1) or m.group(2)): _emit(ctx, "source", path, a, i, lines, "")
        bare = re.sub(r"\"[^\"]*\"|'[^']*'|`[^`]*`", " ", ln)       # quoted text of any length is data, not identifiers
        bare = re.sub(r"//.*$|/\*.*?\*/", " ", bare)                      # trailing comments
        for m in _ID_RE.finditer(bare):
            for a in algos_from_identifier(m.group(0)): _emit(ctx, "source", path, a, i, lines, m.group(0))


# ------------------------------------------------------------------ configs / text
_PROTO_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?:\.[01])?)\b(?!\.[23])")
_CIPHER_RE = re.compile(r"(?<![!\-+@\w])(RC4|3DES|DES-CBC3|DES3|DES-CBC|EXPORT|aNULL|eNULL|MD5)(?![\w])")
_KEYGEN_RE = re.compile(r"(?:genrsa|rsa:\d|ssh-keygen[^\n]*-t\s*rsa|ssh-keygen[^\n]*-b\s*\d)", re.I)
_MAP_PROTO = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLSv1": "TLSv1.0", "TLSv1.0": "TLSv1.0", "TLSv1.1": "TLSv1.1"}


def _scan_text_config(ctx, path, text):
    lines = text.splitlines()
    for i, ln in enumerate(lines, 1):
        if ln.lstrip().startswith(("#", "//", ";")): continue
        for m in _PROTO_RE.finditer(ln):
            if re.search(r"(?i)protocol|ssl|tls", ln) and "!" + m.group(1) not in ln and "no" + m.group(1) not in ln.lower():
                ctx.add(make_finding("source", path, _MAP_PROTO[m.group(1)], i, None, ln.strip()))
        if re.search(r"(?i)cipher", ln):
            for m in _CIPHER_RE.finditer(ln):
                t = m.group(1)
                a = {"RC4": "RC4", "3DES": "3DES", "DES-CBC3": "3DES", "DES3": "3DES", "DES-CBC": "DES", "EXPORT": "EXPORT-cipher",
                     "aNULL": "NULL-cipher", "eNULL": "NULL-cipher", "MD5": "MD5"}[t]
                ctx.add(make_finding("source", path, a, i, None, ln.strip()))
        if _KEYGEN_RE.search(ln):
            ctx.add(make_finding("source", path, "RSA", i, find_key_size(ln), ln.strip()))
        if re.search(r"ssh-keygen[^\n]*-t\s*dsa", ln):
            ctx.add(make_finding("source", path, "DSA", i, 1024, ln.strip()))


# ------------------------------------------------------------------ certificates & keys
def _key_algo(k):
    if isinstance(k, (rsa.RSAPrivateKey, rsa.RSAPublicKey)): return "RSA", k.key_size, None
    if isinstance(k, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)): return "ECC", k.curve.key_size, k.curve.name
    if isinstance(k, (dsa.DSAPrivateKey, dsa.DSAPublicKey)): return "DSA", k.key_size, None
    if isinstance(k, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)): return "Ed25519", None, None
    if isinstance(k, (x25519.X25519PrivateKey, x25519.X25519PublicKey)): return "X25519", None, None
    if isinstance(k, (dh.DHPrivateKey, dh.DHPublicKey)): return "DH", k.key_size, None
    return None, None, None


def cert_info(cert, layer, location):
    algo, size, curve = _key_algo(cert.public_key())
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except Exception:
        sans = []
    return {"layer": layer, "location": location, "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(), "serial": format(cert.serial_number, "x"),
            "not_before": nb.isoformat(), "not_after": na.isoformat(), "expired": now > na,
            "days_left": (na - now).days, "key_algorithm": algo, "key_size": size, "curve": curve,
            "signature_algorithm": getattr(cert.signature_algorithm_oid, "_name", cert.signature_algorithm_oid.dotted_string),
            "signature_hash": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
            "self_signed": cert.subject == cert.issuer, "sans": sans[:20]}


def _add_cert(ctx, layer, location, cert, line=None):
    info = cert_info(cert, layer, location)
    ctx.certificates.append(info)
    if info["key_algorithm"]:
        ctx.add(make_finding(layer, location, info["key_algorithm"], line, info["key_size"],
                             f"X.509 certificate key: {info['subject']}", {"cert": info["subject"], "curve": info["curve"]},
                             purpose="signature"))
    h = info["signature_hash"]
    if h in ("md5", "sha1"):
        ctx.add(make_finding(layer, location, "MD5" if h == "md5" else "SHA-1", line, None,
                             f"Certificate {info['subject']} signed with {h}", {"cert": info["subject"]}))


_PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.+?)-----END \1-----", re.S)


def _scan_pem(ctx, path, text, layer="source"):
    for m in _PEM_RE.finditer(text):
        kind, block, line = m.group(1), m.group(0).encode(), text.count("\n", 0, m.start()) + 1
        try:
            if "CERTIFICATE" in kind and "REQUEST" not in kind:
                _add_cert(ctx, layer, path, x509.load_pem_x509_certificate(block), line)
            elif kind.endswith("PRIVATE KEY"):
                try:
                    a, s, c = _key_algo(serialization.load_pem_private_key(block, None))
                except TypeError:
                    a, s, c = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECC", "DSA PRIVATE KEY": "DSA"}.get(kind), None, None
                    ctx.warnings.append(f"{path}:{line}: encrypted private key committed to repository")
                if a: ctx.add(make_finding(layer, path, a, line, s, f"Private key committed to repository ({kind})", {"secret": True, "curve": c}))
            elif "PUBLIC KEY" in kind:
                a, s, c = _key_algo(serialization.load_pem_public_key(block))
                if a: ctx.add(make_finding(layer, path, a, line, s, f"Public key ({kind})", {"curve": c}))
        except Exception as e:
            ctx.warnings.append(f"{path}:{line}: could not parse {kind}: {e}")


# ------------------------------------------------------------------ manifests
LIBS = [("pycrypto", "unmaintained since 2013 (CVE-2013-7459); replace with pycryptodome/cryptography", False),
        ("pycryptodome", "", False), ("cryptography", "", False), ("pyopenssl", "", False), ("paramiko", "", False),
        ("pynacl", "", False), ("liboqs", "post-quantum (Open Quantum Safe)", True), ("oqs", "post-quantum (Open Quantum Safe)", True),
        ("bcprov", "BouncyCastle", False), ("bcpkix", "BouncyCastle", False), ("bouncycastle", "BouncyCastle", False),
        ("crypto-js", "deprecated JS library", False), ("node-forge", "", False), ("golang.org/x/crypto", "", False),
        ("cloudflare/circl", "post-quantum (CIRCL)", True), ("open-quantum-safe", "post-quantum (OQS)", True),
        ("libsodium", "", False), ("openssl", "", False)]


def _scan_manifest(ctx, path, text):
    low = text.lower()
    for name, note, pqc in LIBS:
        m = re.search(rf"(?<![\w-]){re.escape(name)}[\w\-./]*[\"']?\s*[:=<>~@ ]*\s*[\"'^~]?([0-9][\w.\-]*)?", low)
        if m:
            ctx.libraries.append({"name": name, "version": m.group(1), "manifest": path, "note": note, "pqc": pqc})


# ------------------------------------------------------------------ binaries
def _b(h): return bytes.fromhex(h)


P384 = "ff" * 28 + "fe" + "ffffffff" + "00" * 8 + "ffffffff"
CONSTS = [
    ("AES", None, "AES S-box", [_b("637c777bf26b6fc53001672bfed7ab76")]),
    ("AES", None, "AES inverse S-box", [_b("52096ad53036a538bf40a39e81f3d7fb")]),
    ("SHA-256", None, "SHA-256 round constants", [_b("428a2f9871374491b5c0fbcf"), _b("982f8a4291443771cffbc0b5")]),
    ("SHA-512", None, "SHA-512 round constants", [_b("428a2f98d728ae22"), _b("22ae28d7982f8a42")]),
    ("SHA-1", None, "SHA-1 initial state", [_b("67452301efcdab8998badcfe10325476c3d2e1f0"),
                                             _b("0123456789abcdeffedcba9876543210f0e1d2c3")]),
    ("MD5", None, "MD5 round constants", [_b("d76aa478e8c7b756"), _b("78a46ad756b7c7e8")]),
    ("DES", None, "DES initial permutation table", [bytes([58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4])]),
    ("DES", None, "DES S-box 1", [bytes([14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7])]),
    ("Blowfish", None, "Blowfish P-array", [_b("243f6a8885a308d313198a2e03707344"), _b("886a3f24d308a3852e8a191344737003")]),
    ("ChaCha20", None, "ChaCha20 sigma constant", [b"expand 32-byte k"]),
    ("ECC", 256, "NIST P-256 field prime", [_b("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")]),
    ("ECC", 256, "secp256k1 field prime", [_b("f" * 56 + "fffffffefffffc2f")]),
    ("ECC", 384, "NIST P-384 field prime", [_b(P384)]),
]
OIDS = [
    ("06092a864886f70d010101", "RSA", None, "rsaEncryption"), ("06092a864886f70d010105", "SHA-1", None, "sha1WithRSA"),
    ("06092a864886f70d010104", "MD5", None, "md5WithRSA"), ("06092a864886f70d01010b", "RSA", None, "sha256WithRSA"),
    ("06082a864886f70d0205", "MD5", None, "md5"), ("06052b0e03021a", "SHA-1", None, "sha1"),
    ("06052b0e030207", "DES", None, "des-cbc"), ("06082a864886f70d0307", "3DES", None, "des-ede3-cbc"),
    ("06082a864886f70d0304", "RC4", None, "rc4"), ("06082a864886f70d0302", "RC2", None, "rc2-cbc"),
    ("0609608648016503040102", "AES-128", None, "aes128-cbc"), ("0609608648016503040106", "AES-128", None, "aes128-gcm"),
    ("060960864801650304012a", "AES-256", None, "aes256-cbc"), ("060960864801650304012e", "AES-256", None, "aes256-gcm"),
    ("0609608648016503040201", "SHA-256", None, "sha256"), ("0609608648016503040202", "SHA-384", None, "sha384"),
    ("06072a8648ce3d0201", "ECC", None, "id-ecPublicKey"), ("06082a8648ce3d030107", "ECC", 256, "prime256v1"),
    ("06052b81040022", "ECC", 384, "secp384r1"), ("06052b8104000a", "ECC", 256, "secp256k1"),
    ("06052b81040023", "ECC", 521, "secp521r1"), ("06072a8648ce3d0401", "SHA-1", None, "ecdsa-with-SHA1"),
    ("06082a8648ce3d040302", "ECDSA", None, "ecdsa-with-SHA256"), ("06072a8648ce380401", "DSA", None, "dsa"),
    ("06092a864886f70d010301", "DH", None, "dhKeyAgreement"), ("06032b656e", "X25519", None, "X25519"),
    ("06032b6570", "Ed25519", None, "Ed25519"), ("0609608648016503040402", "ML-KEM", None, "ML-KEM-768"),
    ("0609608648016503040312", "ML-DSA", None, "ML-DSA-65"),
]
OIDS = [(bytes.fromhex(h), a, s, n) for h, a, s, n in OIDS]
SYM_RE = re.compile(rb"(?:EVP|MD5|SHA\d*|DES|RC4|RC2|RSA|DSA|DH|EC|ECDSA|ECDH|BF|AES|SSLv\d+|TLSv\d+|X25519|ED25519|OQS|"
                    rb"mbedtls|wc|gnutls|ossl|OPENSSL|CRYPTO)_[A-Za-z0-9_]{2,60}")
OPENSSL_VER_RE = re.compile(rb"OpenSSL (\d+)\.(\d+)\.(\d+)([a-z]?)")
PRINT_RE = re.compile(rb"[\x20-\x7e]{3,48}")


def _fmt(data):
    if data[:4] == b"\x7fELF": return "ELF"
    if data[:2] == b"MZ": return "PE"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Java class" if data[4:6] == b"\x00\x00" and data[:4] == b"\xca\xfe\xba\xbe" else "Mach-O"
    return "binary"


def _add_table_symbol(add, symbol, offset, table):
    if isinstance(symbol, bytes):
        symbol = symbol.decode("ascii", "replace")
    if not symbol:
        return
    for algo in algos_from_identifier(symbol):
        add(algo, None, "symbol-table", f"{table}: {symbol}", offset)


def _scan_elf_symbols(ctx, data, add):
    try:
        elf = ELFFile(io.BytesIO(data))
        for section in elf.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            entry_size = int(section["sh_entsize"])
            if entry_size <= 0:
                continue
            base = int(section["sh_offset"])
            for index, symbol in enumerate(section.iter_symbols()):
                _add_table_symbol(add, symbol.name, base + index * entry_size, section.name)
    except (ELFError, ValueError, IndexError, struct.error) as exc:
        ctx.warnings.append(f"ELF symbol-table parsing failed: {exc}")


def _scan_pe_coff_symbols(data, pe, add):
    table_offset = int(pe.FILE_HEADER.PointerToSymbolTable)
    symbol_count = int(pe.FILE_HEADER.NumberOfSymbols)
    table_end = table_offset + symbol_count * 18
    if not table_offset or not symbol_count or table_end + 4 > len(data):
        return
    string_table_size = struct.unpack_from("<I", data, table_end)[0]
    string_table_end = table_end + string_table_size
    if string_table_size < 4 or string_table_end > len(data):
        return
    offset = table_offset
    for _ in range(symbol_count):
        if offset + 18 > table_end:
            break
        record = data[offset:offset + 18]
        name_field = record[:8]
        if name_field[:4] == b"\0\0\0\0":
            name_offset = struct.unpack_from("<I", name_field, 4)[0]
            name_start = table_end + name_offset
            if 4 <= name_offset < string_table_size and name_start < string_table_end:
                name_end = data.find(b"\0", name_start, string_table_end)
                if name_end >= 0:
                    name = data[name_start:name_end]
                else:
                    name = b""
            else:
                name = b""
        else:
            name = name_field.split(b"\0", 1)[0]
        _add_table_symbol(add, name, offset, "PE COFF")
        aux_count = record[17]
        offset += (1 + aux_count) * 18


def _scan_pe_symbols(ctx, data, add):
    try:
        pe = pefile.PE(data=data, fast_load=False)
        for descriptor in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
            for entry in descriptor.imports:
                if entry.name:
                    offset = getattr(entry, "name_offset", getattr(entry, "thunk_offset", 0))
                    _add_table_symbol(add, entry.name, int(offset), "PE import")
        exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if exports:
            for entry in exports.symbols:
                if entry.name:
                    _add_table_symbol(add, entry.name, int(getattr(entry, "name_offset", 0)), "PE export")
        _scan_pe_coff_symbols(data, pe, add)
    except (pefile.PEFormatError, ValueError, IndexError, struct.error) as exc:
        ctx.warnings.append(f"PE symbol-table parsing failed: {exc}")


def _scan_binary(ctx, path, data):
    fmt = _fmt(data)
    seen = {}

    def add(algo, size, kind, detail, off):
        k = (algo, size, kind)
        if k in seen:
            seen[k]["meta"]["count"] += 1; return
        f = make_finding("binary", path, algo, None, size, f"{kind}: {detail} @0x{off:x}",
                         {"offset": off, "signature": kind, "format": fmt, "count": 1})
        seen[k] = f; ctx.add(f)

    for algo, size, label, pats in CONSTS:
        for p in pats:
            i = data.find(p)
            if i >= 0:
                add(algo, size, "constant", label, i); break
    for oid, algo, size, name in OIDS:
        i = data.find(oid)
        if i >= 0: add(algo, size, "oid", f"{name} ({oid.hex()})", i)
    for m in SYM_RE.finditer(data):
        sym = m.group(0).decode("ascii", "replace")
        for a in algos_from_identifier(sym): add(a, None, "symbol", sym, m.start())
    if fmt == "ELF":
        _scan_elf_symbols(ctx, data, add)
    elif fmt == "PE":
        _scan_pe_symbols(ctx, data, add)
    if fmt == "Java class" or path.lower().endswith(".class"):
        for m in PRINT_RE.finditer(data):
            for a in string_algos(m.group(0).decode("ascii")): add(a, None, "class-constant", m.group(0).decode(), m.start())
    for m in list(OPENSSL_VER_RE.finditer(data))[:3]:
        v = tuple(int(x) for x in m.groups()[:3]); ver = ".".join(map(str, v)) + m.group(4).decode()
        eol = v < (3, 0, 0)
        ctx.libraries.append({"name": "openssl", "version": ver, "manifest": path, "pqc": v >= (3, 5, 0),
                              "note": "end-of-life, no PQC" if eol else ("supports ML-KEM / X25519MLKEM768" if v >= (3, 5, 0) else "supported, no PQC groups")})
        if eol:
            ctx.add(make_finding("binary", path, "RSA", None, None, f"Embedded OpenSSL {ver} is end-of-life", {"library": f"openssl {ver}"}))
            ctx.findings[-1].update(severity="HIGH", algorithm=f"OpenSSL {ver} (EOL)", rationale="End-of-life OpenSSL; no security fixes and no post-quantum groups.",
                                    pqc_target="OpenSSL 3.5+", base_algorithm="OpenSSL", primitive="other", oid=None, hndl=False)


# ------------------------------------------------------------------ dispatcher
def _is_binary(data):
    return b"\x00" in data[:8192]


def scan_bytes(ctx, path, data, depth=0):
    if ctx.skipped(path):
        ctx.ignored += 1; return
    ctx.files += 1
    ctx.expanded += len(data)
    if ctx.expanded > MAX_EXPANDED:
        if not any("expansion limit" in w for w in ctx.warnings): ctx.warnings.append("expansion limit reached; remaining content skipped")
        return
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    inside_archive = "!/" in path
    if name == "codeowners":
        from ownership import rel_path, CODEOWNERS_PATHS
        p = rel_path(path)
        for canon in CODEOWNERS_PATHS:           # at the repo root, or under the single top-level folder of a zip / GitHub archive
            if ctx.codeowners is None and (p == canon or (p.endswith("/" + canon) and p.count("/") == canon.count("/") + 1)):
                ctx.codeowners = data.decode("utf-8", "replace"); ctx.codeowners_prefix = p[:len(p) - len(canon)]
    # archives
    if depth < 3:
        try:
            if ext in (".zip", ".jar", ".war", ".whl") or (data[:4] == b"PK\x03\x04" and ext not in (".docx", ".xlsx", ".pptx")):
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    for zi in z.infolist():
                        if zi.is_dir() or ".." in zi.filename.split("/"): continue
                        if zi.file_size > ctx.max_file:
                            ctx.warn_big(f"{path}!/{zi.filename}", zi.file_size); continue
                        if ctx.skipped(f"{path}!/{zi.filename}"): ctx.ignored += 1; continue
                        scan_bytes(ctx, f"{path}!/{zi.filename}", z.read(zi), depth + 1)
                return
            if ext in (".tar", ".tgz", ".gz") or name.endswith(".tar.gz") or data[257:262] == b"ustar":
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
                    for mi in t:
                        if not mi.isfile() or ".." in mi.name.split("/"): continue
                        if mi.size > ctx.max_file:
                            ctx.warn_big(f"{path}!/{mi.name}", mi.size); continue
                        if ctx.skipped(f"{path}!/{mi.name}"): ctx.ignored += 1; continue
                        f = t.extractfile(mi)
                        if f: scan_bytes(ctx, f"{path}!/{mi.name}", f.read(), depth + 1)
                return
        except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError):
            pass
    if len(data) > ctx.max_file:
        ctx.warnings.append(f"{path}: skipped ({len(data) // 1048576} MB exceeds the {ctx.max_file // 1048576} MB limit)"); return
    if ext in PCAP_EXT or data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        import sniffer
        sniffer.analyze_pcap_bytes(ctx, path, data); return
    if ext in RUST_AST_LANG:
        _scan_rust_ast(ctx, path, data, RUST_AST_LANG[ext]); return
    if ext in LEX_EXT: _scan_lexical(ctx, path, data.decode("utf-8", "replace")); return
    binary = _is_binary(data)
    if not binary:
        text = data.decode("utf-8", "replace")
        if name.startswith("dockerfile") or ext in CONFIG_EXT or (inside_archive and ext == ".json"):
            _scan_text_config(ctx, path, text)
        if "-----BEGIN" in text[:200000]: _scan_pem(ctx, path, text)
        if name in MANIFESTS: _scan_manifest(ctx, path, text)
        return
    if ext in (".der", ".cer", ".crt"):
        try:
            _add_cert(ctx, "source", path, x509.load_der_x509_certificate(data)); return
        except Exception:
            pass
    _scan_binary(ctx, path, data)


def scan_dir(ctx, root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and (ctx.include_deps or d not in DEP_DIRS)]
        for fn in fns:
            fp = os.path.join(dp, fn)
            if os.path.islink(fp): continue
            try:
                if os.path.getsize(fp) > ctx.max_file:
                    ctx.warnings.append(f"{os.path.relpath(fp, root)}: skipped (too large)"); continue
                with open(fp, "rb") as fh: scan_bytes(ctx, os.path.relpath(fp, root).replace(os.sep, "/"), fh.read())
            except OSError as e:
                ctx.warnings.append(f"{fp}: {e}")


# ------------------------------------------------------------------ live TLS
HOST_RE = re.compile(r"^[A-Za-z0-9._\-]+$")
VERS = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
WEAK_FAMILIES = [("RC4", "RC4"), ("3DES", "3DES"), ("DES-CBC-SHA", "DES"), ("EXPORT", "EXPORT-cipher"), ("NULL", "NULL-cipher")]
_LOCAL_UNSUPPORTED = ("NO_PROTOCOLS_AVAILABLE", "UNSUPPORTED_PROTOCOL", "NO_CIPHERS_AVAILABLE", "NO_CIPHER", "UNKNOWN_PROTOCOL")


def parse_target(s, default_port=443):
    s = s.strip()
    s = re.sub(r"^[a-z]+://", "", s).split("/")[0]
    host, port = s, default_port
    if s.count(":") == 1:
        host, p = s.split(":"); port = int(p)
    if not HOST_RE.match(host) or not (0 < port < 65536):
        raise ValueError(f"invalid host: {s!r}")
    if os.environ.get("CRYPTOBOM_BLOCK_PRIVATE") == "1":
        for ai in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP):
            ip = ipaddress.ip_address(ai[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                raise ValueError(f"{host} resolves to a private address (blocked by CRYPTOBOM_BLOCK_PRIVATE)")
    return host, port


def _ctx(minv, maxv, ciphers=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            c.minimum_version = minv; c.maximum_version = maxv
        except (ValueError, ssl.SSLError):
            return None
    if maxv != ssl.TLSVersion.TLSv1_3 or ciphers:
        try: c.set_ciphers(ciphers or "ALL:@SECLEVEL=0")
        except ssl.SSLError: return None
    return c


def _chain_der(ss):
    try:
        if hasattr(ss, "get_unverified_chain"):
            return [c if isinstance(c, bytes) else c.public_bytes(ssl.ENCODING_DER) for c in ss.get_unverified_chain()]
        import _ssl
        return [c.public_bytes(_ssl.ENCODING_DER) for c in ss._sslobj.get_unverified_chain()]
    except Exception:
        return []


def _handshake(host, port, ctx, timeout):
    with socket.create_connection((host, port), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=host if not re.match(r"^[\d.]+$", host) else None) as ss:
            leaf = ss.getpeercert(True)
            chain = _chain_der(ss) or ([leaf] if leaf else [])
            return {"version": ss.version(), "cipher": ss.cipher(), "chain": chain}


def _try(host, port, ctx, timeout):
    """True/False/None(unknown because the local OpenSSL cannot attempt it)."""
    if ctx is None: return None
    try:
        _handshake(host, port, ctx, timeout); return True
    except ssl.SSLError as e:
        return None if any(k in str(e).upper() for k in _LOCAL_UNSUPPORTED) else False
    except (OSError, ValueError):
        return False


def _openssl_cli(host, port, timeout):
    exe = shutil.which("openssl")
    if not exe: return None, None, None
    try:
        v = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", v); ver = tuple(map(int, m.groups())) if m else (0, 0, 0)
        r = subprocess.run([exe, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-brief"],
                           input="", capture_output=True, text=True, timeout=timeout + 10)
        out = r.stdout + r.stderr
        g = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out) or re.search(r"Server Temp Key:\s*([A-Za-z0-9\-_ ]+?)(?:,|\n)", out)
        group = g.group(1).strip() if g else None
        pq = None if ver < (3, 5, 0) or not group else bool(re.search(r"mlkem|kyber", group, re.I))
        return ".".join(map(str, ver)), group, pq
    except Exception:
        return None, None, None


def _group_algo(g):
    gl = g.lower()
    if "mlkem" in gl or "kyber" in gl: return "X25519MLKEM768", None
    if gl.startswith("x25519"): return "X25519", None
    if gl.startswith("ffdhe") or gl.startswith("dh"): return "DH", None
    m = re.search(r"(256|384|521)", gl)
    return "ECDH", int(m.group(1)) if m else None


def _cipher_algos(version, name):
    out = []
    n = name.upper()
    if n.startswith("TLS_"):
        bulk = "AES-256" if "AES_256" in n else "AES-128" if "AES_128" in n else "ChaCha20" if "CHACHA20" in n else None
        return [], bulk, None
    kex = "ECDH" if n.startswith("ECDHE") else "DH" if n.startswith("DHE") else "RSA"
    bulk = ("RC4" if "RC4" in n else "3DES" if ("3DES" in n or "DES-CBC3" in n) else "DES" if n.startswith("DES") or "-DES-" in n
            else "NULL-cipher" if "NULL" in n else "EXPORT-cipher" if n.startswith("EXP") else "AES-256" if "AES256" in n
            else "AES-128" if "AES128" in n else "ChaCha20" if "CHACHA20" in n else None)
    mac = "MD5" if n.endswith("-MD5") else "HMAC-SHA1" if n.endswith("-SHA") else None
    return [kex], bulk, mac


def scan_tls_host(target, timeout=8):
    host, port = parse_target(target)
    loc = f"{host}:{port}"
    res = {"host": host, "port": port, "location": loc, "reachable": False, "error": None, "negotiated": None,
           "versions": {}, "weak_ciphers": {}, "group": None, "pq_hybrid": None, "openssl_cli": None,
           "trusted": None, "trust_error": None, "certificates": []}
    ctx = ScanCtx()
    try:
        first = _handshake(host, port, _ctx(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3, None) or ssl.create_default_context(), timeout)
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"; return res, ctx
    res["reachable"] = True
    ver, ciph = first["version"], first["cipher"]
    res["negotiated"] = {"version": ver.replace("TLSv", "TLSv") if ver else None, "cipher": ciph[0], "bits": ciph[2]}
    try:
        ssl.create_default_context().wrap_socket(socket.create_connection((host, port), timeout=timeout), server_hostname=host).close()
        res["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        res["trusted"], res["trust_error"] = False, e.verify_message
    except Exception as e:
        res["trusted"], res["trust_error"] = None, str(e)
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        vf = {n: ex.submit(_try, host, port, _ctx(v, v), timeout) for n, v in VERS}
        wf = {fam: ex.submit(_try, host, port, _ctx(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2, f"{fam}:@SECLEVEL=0"), timeout)
              for fam, _ in WEAK_FAMILIES}
        cli = ex.submit(_openssl_cli, host, port, timeout)
        res["versions"] = {n: f.result() for n, f in vf.items()}
        res["weak_ciphers"] = {k: f.result() for k, f in wf.items()}
        res["openssl_cli"], res["group"], res["pq_hybrid"] = cli.result()
    res["versions"][ver] = True
    for n, ok in res["versions"].items():
        if ok: ctx.add(make_finding("tls", loc, n, None, None, f"Server accepts {n}", {"probe": "version"}))
    for fam, algo in WEAK_FAMILIES:
        if res["weak_ciphers"].get(fam): ctx.add(make_finding("tls", loc, algo, None, None, f"Server accepts {fam} cipher suites", {"probe": "cipher"}))
    kex, bulk, mac = _cipher_algos(ver, ciph[0])
    ev = f"{ver} {ciph[0]}"
    if ver == "TLSv1.3" or res["group"]:
        if res["group"]:
            ka, ks = _group_algo(res["group"])
            note = "" if res["pq_hybrid"] is not None else " (local OpenSSL CLI < 3.5 cannot offer hybrid groups, so a hybrid server would not be detected; install OpenSSL 3.5+ for a definitive result)"
            ctx.add(make_finding("tls", loc, ka, None, ks, f"{ev}; key-exchange group {res['group']}{note}", {"group": res["group"], "inconclusive": bool(note)}))
        elif ver == "TLSv1.3":
            ctx.add(make_finding("tls", loc, "ECDH", None, None, f"{ev}; group undetected, assuming classical (needs OpenSSL>=3.5 CLI to confirm hybrid)",
                                 {"assumed": True}))
    for k in kex:
        if not res["group"] or k == "RSA":
            ctx.add(make_finding("tls", loc, k, None, None, f"{ev}; {'static RSA key transport (no forward secrecy)' if k == 'RSA' else 'classical key exchange'}"))
    for a in (bulk, mac):
        if a: ctx.add(make_finding("tls", loc, a, None, None, ev))
    for der in res_chain(first):
        try:
            _add_cert(ctx, "tls", loc, x509.load_der_x509_certificate(der))
        except Exception as e:
            ctx.warnings.append(f"{loc}: certificate parse failed: {e}")
    res["certificates"] = [c for c in ctx.certificates]
    return res, ctx


def res_chain(first):
    return first.get("chain", [])


# ------------------------------------------------------------------ repo clone
REPO_RE = re.compile(r"^https://[\w.\-]+(:\d+)?/[\w.\-~/]+$")


def clone_repo(url, ref=None):
    if not REPO_RE.match(url): raise ValueError("repo url must be a plain https:// git URL")
    d = tempfile.mkdtemp(prefix="cbg-repo-")
    cmd = ["git", "clone", "--depth", "1", "--quiet"] + (["--branch", ref] if ref else []) + ["--", url, d]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if r.returncode:
        shutil.rmtree(d, ignore_errors=True); raise RuntimeError(f"git clone failed: {r.stderr.strip()[:300]}")
    return d


# ------------------------------------------------------------------ orchestration
def perform_scan(files=(), code=None, filename="snippet.py", hosts=(), repo_url=None, repo_ref=None,
                 include_deps=False, ownership_rules="", default_owner="", k8s=None, capture=None, ignore_globs="", max_file_mb=None):
    """files: iterable of (name, bytes). Returns raw result dict (not yet scored)."""
    ctx = ScanCtx()
    ctx.include_deps = include_deps
    ctx.ignore_globs = [g.strip() for g in (ignore_globs or "").replace(",", "\n").splitlines() if g.strip()]
    if max_file_mb: ctx.max_file = max(1, int(max_file_mb)) * 1024 * 1024
    tls = []
    for name, data in files:
        scan_bytes(ctx, os.path.basename(name) or "upload", data)
    if code:
        scan_bytes(ctx, os.path.basename(filename) or "snippet.py", code.encode("utf-8"))
    if repo_url:
        d = clone_repo(repo_url, repo_ref)
        try:
            scan_dir(ctx, d)
            ctx.findings = [{**f, "location": f"{repo_url.rstrip('/').split('/')[-1]}:{f['location']}"} if f["layer"] != "tls" else f for f in ctx.findings]
            for c in ctx.certificates: c["location"] = f"{repo_url.rstrip('/').split('/')[-1]}:{c['location']}"
        finally:
            shutil.rmtree(d, ignore_errors=True)
    cap_info = None
    if capture is not None:
        import sniffer
        cap_info = sniffer.capture(ctx, capture.get("interface"), capture.get("seconds", 20))
    k8s_info = None
    if k8s is not None:
        import k8s_scanner
        k8s_info = k8s_scanner.scan_cluster(ctx, k8s.get("context"), k8s.get("namespace"), k8s.get("scan_images", False))
    host_list = [h for h in hosts if h and h.strip()]
    if k8s_info and k8s.get("scan_hosts", True):
        host_list += [h for h in k8s_info["hosts"] if h not in host_list]
    if host_list:
        with cf.ThreadPoolExecutor(max_workers=4) as ex:
            futs = {h: ex.submit(scan_tls_host, h) for h in host_list}
            for h, f in futs.items():
                try:
                    r, c = f.result()
                    tls.append(r); ctx.findings += c.findings; ctx.certificates += c.certificates; ctx.warnings += c.warnings
                    if r["error"]: ctx.warnings.append(f"{h}: {r['error']}")
                except ValueError as e:
                    tls.append({"host": h, "location": h, "reachable": False, "error": str(e)}); ctx.warnings.append(str(e))
    # certificates appear once per findings source; dedupe cert list
    seen, certs = set(), []
    for c in ctx.certificates:
        k = (c["location"], c["serial"], c["subject"])
        if k not in seen: seen.add(k); certs.append(c)
    libs = list({(l["name"], l.get("version"), l["manifest"]): l for l in ctx.libraries}.values())
    findings = dedupe(ctx.findings)
    from ownership import assign_owners
    assign_owners(findings, certs, ownership_rules, ctx.codeowners, default_owner, ctx.codeowners_prefix)
    return {"findings": findings, "certificates": certs, "libraries": libs, "tls": tls + ctx.tls_flows,
            "warnings": ctx.warnings, "files_scanned": ctx.files, "files_ignored": ctx.ignored,
            "codeowners_found": ctx.codeowners is not None, "k8s": k8s_info, "capture": cap_info}
