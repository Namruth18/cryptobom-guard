"""Shared cryptographic knowledge base: algorithm classification, name matching,
quantum-risk scoring and the CI policy gate. Used by every scanner layer."""
import re

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"]
SEV_POINTS = {"CRITICAL": 0, "HIGH": 25, "MEDIUM": 55, "LOW": 85, "SAFE": 100}
SEV_RISK = {"CRITICAL": 95, "HIGH": 75, "MEDIUM": 45, "LOW": 15, "SAFE": 0}

# name -> (primitive, severity, quantum_status, purpose, pqc_target, oid, why)
# primitive values are the CycloneDX 1.6 enum values.
_BROKEN = "broken-classically"
_QVULN = "quantum-vulnerable"
_QWEAK = "quantum-weakened"
_QSAFE = "quantum-safe"

ALGOS = {
    "MD5": ("hash", "CRITICAL", _BROKEN, "digest", "SHA-256 or SHA3-256", "1.2.840.113549.2.5", "Collisions are practical; deprecated everywhere."),
    "SHA-1": ("hash", "CRITICAL", _BROKEN, "digest", "SHA-256 or SHA3-256", "1.3.14.3.2.26", "Chosen-prefix collisions demonstrated; NIST deprecated."),
    "DES": ("block-cipher", "CRITICAL", _BROKEN, "encryption", "AES-256-GCM", "1.3.14.3.2.7", "56-bit key is brute-forceable."),
    "3DES": ("block-cipher", "CRITICAL", _BROKEN, "encryption", "AES-256-GCM", "1.2.840.113549.3.7", "64-bit block (Sweet32); NIST disallowed after 2023."),
    "RC4": ("stream-cipher", "CRITICAL", _BROKEN, "encryption", "AES-256-GCM or ChaCha20-Poly1305", "1.2.840.113549.3.4", "Keystream biases; prohibited in TLS (RFC 7465)."),
    "RC2": ("block-cipher", "CRITICAL", _BROKEN, "encryption", "AES-256-GCM", "1.2.840.113549.3.2", "Weak legacy cipher."),
    "Blowfish": ("block-cipher", "HIGH", _BROKEN, "encryption", "AES-256-GCM", None, "64-bit block size (Sweet32)."),
    "AES-ECB": ("block-cipher", "HIGH", "classically-weak", "encryption", "AES-256-GCM", None, "ECB leaks plaintext patterns; use an AEAD mode."),
    "HMAC-SHA1": ("mac", "MEDIUM", _QSAFE, "authentication", "HMAC-SHA256", None, "SHA-1 based MAC; migrate when convenient."),
    "RSA": ("pke", "HIGH", _QVULN, "unknown", "ML-KEM-768 (key establishment) / ML-DSA-65 (signatures)", "1.2.840.113549.1.1.1", "Broken by Shor's algorithm."),
    "DSA": ("signature", "MEDIUM", _QVULN, "signature", "ML-DSA-65", "1.2.840.10040.4.1", "Broken by Shor's algorithm; also deprecated by NIST."),
    "DH": ("key-agree", "HIGH", _QVULN, "key-establishment", "X25519MLKEM768 hybrid", "1.2.840.113549.1.3.1", "Broken by Shor's algorithm; harvest-now-decrypt-later target."),
    "ECDH": ("key-agree", "HIGH", _QVULN, "key-establishment", "X25519MLKEM768 hybrid", None, "Broken by Shor's algorithm; harvest-now-decrypt-later target."),
    "X25519": ("key-agree", "HIGH", _QVULN, "key-establishment", "X25519MLKEM768 hybrid", "1.3.101.110", "Classical-only key exchange; harvest-now-decrypt-later target."),
    "ECC": ("pke", "HIGH", _QVULN, "unknown", "ML-KEM-768 / ML-DSA-65", "1.2.840.10045.2.1", "Elliptic-curve crypto is broken by Shor's algorithm."),
    "ECDSA": ("signature", "MEDIUM", _QVULN, "signature", "ML-DSA-65", None, "Signatures break only once a CRQC exists; migrate on CA timeline."),
    "Ed25519": ("signature", "MEDIUM", _QVULN, "signature", "ML-DSA-65", "1.3.101.112", "Signatures break only once a CRQC exists."),
    "AES-128": ("block-cipher", "LOW", _QWEAK, "encryption", "AES-256-GCM", "2.16.840.1.101.3.4.1.2", "Grover halves effective strength to ~64 bits; prefer 256."),
    "AES-192": ("block-cipher", "SAFE", _QSAFE, "encryption", None, None, "Acceptable."),
    "AES-256": ("block-cipher", "SAFE", _QSAFE, "encryption", None, "2.16.840.1.101.3.4.1.42", "Quantum-resistant symmetric cipher."),
    "AES": ("block-cipher", "LOW", _QWEAK, "encryption", "AES-256-GCM", None, "Key size not determined; verify it is 256-bit."),
    "ChaCha20": ("stream-cipher", "SAFE", _QSAFE, "encryption", None, None, "256-bit stream cipher."),
    "SHA-224": ("hash", "LOW", _QSAFE, "digest", "SHA-256 or higher", None, "Short digest."),
    "SHA-256": ("hash", "SAFE", _QSAFE, "digest", None, "2.16.840.1.101.3.4.2.1", "Acceptable."),
    "SHA-384": ("hash", "SAFE", _QSAFE, "digest", None, "2.16.840.1.101.3.4.2.2", "Acceptable (CNSA 2.0)."),
    "SHA-512": ("hash", "SAFE", _QSAFE, "digest", None, "2.16.840.1.101.3.4.2.3", "Acceptable."),
    "SHA-3": ("hash", "SAFE", _QSAFE, "digest", None, None, "Acceptable."),
    "ML-KEM": ("kem", "SAFE", _QSAFE, "key-establishment", None, "2.16.840.1.101.3.4.4.2", "NIST FIPS 203 post-quantum KEM."),
    "ML-DSA": ("signature", "SAFE", _QSAFE, "signature", None, "2.16.840.1.101.3.4.3.18", "NIST FIPS 204 post-quantum signature."),
    "SLH-DSA": ("signature", "SAFE", _QSAFE, "signature", None, None, "NIST FIPS 205 post-quantum signature."),
    "Kyber": ("kem", "LOW", _QSAFE, "key-establishment", "ML-KEM-768 (final FIPS 203)", None, "Pre-standard draft of ML-KEM."),
    "Dilithium": ("signature", "LOW", _QSAFE, "signature", "ML-DSA-65 (final FIPS 204)", None, "Pre-standard draft of ML-DSA."),
    "X25519MLKEM768": ("kem", "SAFE", _QSAFE, "key-establishment", None, None, "Hybrid post-quantum key exchange."),
    "SSLv2": ("other", "CRITICAL", _BROKEN, "protocol", "TLS 1.3", None, "Broken protocol."),
    "SSLv3": ("other", "CRITICAL", _BROKEN, "protocol", "TLS 1.3", None, "Broken protocol (POODLE)."),
    "TLSv1.0": ("other", "CRITICAL", _BROKEN, "protocol", "TLS 1.3", None, "Deprecated by RFC 8996."),
    "TLSv1.1": ("other", "CRITICAL", _BROKEN, "protocol", "TLS 1.3", None, "Deprecated by RFC 8996."),
    "TLSv1.2": ("other", "LOW", _QWEAK, "protocol", "TLS 1.3 with hybrid ML-KEM", None, "Acceptable today; no post-quantum key exchange available."),
    "TLSv1.3": ("other", "SAFE", _QSAFE, "protocol", None, None, "Current protocol; confirm hybrid ML-KEM group separately."),
    "NULL-cipher": ("other", "CRITICAL", _BROKEN, "encryption", "AES-256-GCM", None, "No encryption."),
    "EXPORT-cipher": ("other", "CRITICAL", _BROKEN, "encryption", "AES-256-GCM", None, "Export-grade crypto (FREAK/Logjam)."),
}

CLASSICAL_BITS = {"RSA": {512: 56, 768: 64, 1024: 80, 2048: 112, 3072: 128, 4096: 140, 7680: 192, 15360: 256}}
SAFE_RSA, SAFE_EC_BITS = 2048, 224


def classify(algo, key_size=None):
    """Return a normalised description of an algorithm instance."""
    name = algo
    if algo == "AES" and key_size in (128, 192, 256):
        name = f"AES-{key_size}"
    prim, sev, qs, purpose, target, oid, why = ALGOS[name]
    display = name
    if algo in ("RSA", "DSA", "DH") and key_size:
        display = f"{algo}-{key_size}"
        if key_size < SAFE_RSA:
            sev, why = "CRITICAL", f"{key_size}-bit key is below the 2048-bit minimum and quantum-vulnerable."
    elif algo in ("ECC", "ECDSA", "ECDH") and key_size:
        display = f"{algo}-{key_size}"
        if key_size < SAFE_EC_BITS:
            sev, why = "CRITICAL", f"{key_size}-bit curve is too small."
    hndl = purpose in ("key-establishment", "unknown", "encryption") and qs == _QVULN
    classical = None
    if algo == "RSA" and key_size:
        classical = CLASSICAL_BITS["RSA"].get(key_size, int(key_size / 20))
    elif algo in ("ECC", "ECDSA", "ECDH", "X25519", "Ed25519") and key_size:
        classical = key_size // 2
    elif algo == "X25519" or algo == "Ed25519":
        classical = 128
    elif re.fullmatch(r"AES-\d+", name):
        classical = int(name.split("-")[1])
    qlevel = 0 if qs in (_QVULN, _BROKEN) else None
    if name == "AES-128": qlevel = 1
    if name == "AES-192": qlevel = 3
    if name == "AES-256": qlevel = 5
    if name in ("ML-KEM", "ML-DSA", "X25519MLKEM768"): qlevel = 3
    return {"algorithm": display, "base": algo, "primitive": prim, "severity": sev, "quantum_status": qs,
            "purpose": purpose, "hndl": hndl, "pqc_target": target, "oid": oid, "rationale": why,
            "classical_bits": classical, "nist_quantum_level": qlevel}


# ----------------------------------------------------------------- name matching
_TOKEN_MAP = {
    "MD5": "MD5", "SHA1": "SHA-1", "SHA": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384",
    "SHA512": "SHA-512", "SHA3": "SHA-3", "SHA3256": "SHA-3", "SHA3512": "SHA-3",
    "DES": "DES", "DESEDE": "3DES", "3DES": "3DES", "TRIPLEDES": "3DES", "DES3": "3DES",
    "RC4": "RC4", "ARCFOUR": "RC4", "ARC4": "RC4", "RC2": "RC2", "BLOWFISH": "Blowfish",
    "RSA": "RSA", "DSA": "DSA", "DH": "DH", "DIFFIEHELLMAN": "DH", "EC": "ECC", "ECDSA": "ECDSA",
    "ECDH": "ECDH", "ED25519": "Ed25519", "X25519": "X25519", "AES": "AES", "AES128": "AES-128",
    "AES192": "AES-192", "AES256": "AES-256", "CHACHA20": "ChaCha20", "MLKEM": "ML-KEM", "MLKEM768": "ML-KEM",
    "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA", "KYBER": "Kyber", "KYBER768": "Kyber", "DILITHIUM": "Dilithium",
    "HMACMD5": "MD5", "HMACSHA1": "HMAC-SHA1", "X25519MLKEM768": "X25519MLKEM768",
    "SSLV2": "SSLv2", "SSLV3": "SSLv3", "TLSV1": "TLSv1.0", "TLSV10": "TLSv1.0", "TLSV11": "TLSv1.1",
    "TLSV12": "TLSv1.2", "TLSV13": "TLSv1.3",
}
_MODES = {"CBC", "GCM", "CTR", "CFB", "OFB", "ECB", "CCM", "NOPADDING", "PKCS5PADDING", "PKCS7PADDING",
          "PKCS1PADDING", "OAEPPADDING", "PSS", "128", "192", "256", "OAEPWITHSHA256ANDMGF1PADDING"}
_CIPHER_FAMILY = {"AES", "AES-128", "AES-192", "AES-256", "DES", "3DES", "BLOWFISH"}


def algos_from_string(s):
    """Match a string literal such as 'DES/ECB/PKCS5Padding' or 'SHA256withRSA'."""
    if not s or len(s) > 48 or " " in s.strip():
        return []
    toks = [t for t in re.split(r"/|WITH|with|With", s.strip()) if t]
    norm = [re.sub(r"[-_.]", "", t).upper() for t in toks]
    if not norm or len(norm) > 4 or norm[0] not in _TOKEN_MAP and not norm[0].startswith(("SHA", "TLSV", "SSLV")):
        return []
    out = []
    for n in norm:
        if n in _TOKEN_MAP:
            out.append(_TOKEN_MAP[n])
        elif n not in _MODES and not n.startswith("OAEP"):
            return []          # unknown token: probably prose, not an algorithm spec
    if "ECB" in norm and out and out[0] in _CIPHER_FAMILY:
        out.append("AES-ECB")
    return list(dict.fromkeys(out))


def _words(text):
    text = re.sub(r"(TLS|SSL)v(\d)", lambda m: m.group(1).lower() + "v" + m.group(2), text)
    t = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    t = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", t)
    return [w for w in re.split(r"[^A-Za-z0-9]+", t.lower()) if w]


_DES_CO = {"evp", "cipher", "cbc", "ecb", "cfb", "ofb", "crypt", "new", "encrypt", "decrypt", "ede3", "ede",
           "triple", "crypto", "key", "set", "ncbc", "des3", "ctr"}
_HASH_W = {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha224": "SHA-224"}


def algos_from_identifier(text):
    """Match identifiers / dotted names such as hashlib.md5, EVP_des_cbc, rsa.GenerateKey."""
    if len(text) > 80:
        return []
    w = _words(text)
    ws = set(w)
    out = []
    if "md5" in ws: out.append("MD5")
    if "sha1" in ws or ("sha" in ws and "1" in ws): out.append("SHA-1")
    for k, v in _HASH_W.items():
        if k in ws: out.append(v)
    if "des" in ws or "des3" in ws or "3des" in ws or "tripledes" in ws:
        tri = ws & {"triple", "ede3", "ede", "des3", "3des", "tripledes"}
        if tri: out.append("3DES")
        elif ws & _DES_CO or (w[0] == "des" and len(w) > 1): out.append("DES")
    if ws & {"rc4", "arc4", "arcfour"}: out.append("RC4")
    if "rc2" in ws: out.append("RC2")
    if "blowfish" in ws: out.append("Blowfish")
    if "rsa" in ws: out.append("RSA")
    ml = "ml" in ws
    if "ecdsa" in ws: out.append("ECDSA")
    if "ecdh" in ws: out.append("ECDH")
    elif "dsa" in ws and not ml: out.append("DSA")
    if ml and "dsa" in ws: out.append("ML-DSA")
    if ml and "kem" in ws: out.append("ML-KEM")
    if w and w[0] == "ec" and "key" in ws: out.append("ECC")
    if "dh" in ws or "diffie" in ws: out.append("DH")
    if ws & {"secp256r1", "prime256v1", "p256", "secp384r1", "p384", "secp256k1", "secp521r1", "p521"}: out.append("ECC")
    if "ed25519" in ws: out.append("Ed25519")
    if "x25519" in ws: out.append("X25519")
    if "x25519mlkem768" in ws: out.append("X25519MLKEM768")
    if "chacha20" in ws: out.append("ChaCha20")
    if ws & {"mlkem", "mlkem768", "mlkem1024"}: out.append("ML-KEM")
    if ws & {"mldsa", "mldsa65"}: out.append("ML-DSA")
    if "kyber" in ws or "kyber768" in ws: out.append("Kyber")
    if "dilithium" in ws: out.append("Dilithium")
    if "aes" in ws or "aes128" in ws or "aes256" in ws or "aes192" in ws:
        if "aes128" in ws or "128" in ws: out.append("AES-128")
        elif "aes256" in ws or "256" in ws: out.append("AES-256")
        elif "aes192" in ws: out.append("AES-192")
        else: out.append("AES")
        if "ecb" in ws: out.append("AES-ECB")
    elif "ecb" in ws and "rsa" not in ws and ws & {"mode", "modes"}:
        out.append("AES-ECB")
    def _disabled(word):          # SSL_OP_NO_SSLv2, OP_NO_TLSv1 ... only *disable* the protocol
        i = w.index(word)
        return i > 0 and w[i - 1] in ("no", "disable", "disabled", "without")
    if "sslv2" in ws and not _disabled("sslv2"): out.append("SSLv2")
    if "sslv3" in ws and not _disabled("sslv3"): out.append("SSLv3")
    if "tlsv1" in ws and _disabled("tlsv1"):
        pass
    elif "tlsv1" in ws:
        i = w.index("tlsv1")
        nxt = w[i + 1] if i + 1 < len(w) else ""
        out.append({"1": "TLSv1.1", "2": "TLSv1.2", "3": "TLSv1.3"}.get(nxt, "TLSv1.0"))
    if "tlsv11" in ws: out.append("TLSv1.1")
    if "tls10" in ws and not _disabled("tls10"): out.append("TLSv1.0")      # Go: tls.VersionTLS10
    if "tls11" in ws and not _disabled("tls11"): out.append("TLSv1.1")
    if "ssl30" in ws: out.append("SSLv3")
    if "tlsv12" in ws: out.append("TLSv1.2")
    return list(dict.fromkeys(out))


KEYSIZE_RE = [
    re.compile(r"key_?size\s*[=:]\s*(\d{3,5})", re.I),
    re.compile(r"initialize\(\s*(\d{3,5})"),
    re.compile(r"(?:\.|::)generate\(\s*(\d{3,5})"),
    re.compile(r"GenerateKey\([^,()]+(?:\([^)]*\))?\s*,\s*(\d{3,5})"),
    re.compile(r"RSA_generate_key(?:_ex)?\([^,]*,\s*(\d{3,5})"),
    re.compile(r"RSA_(?:size|bits)\s*=\s*(\d{3,5})"),
    re.compile(r"generate_private_key\([^)]*?(\d{4})"),
    re.compile(r"genrsa[^\n]*?\b(\d{3,5})\b"),
    re.compile(r"rsa:(\d{3,5})"),
    re.compile(r"ssh-keygen[^\n]*-b\s*(\d{3,5})"),
]
VALID_SIZES = {256, 384, 512, 521, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360}


def find_key_size(window_text):
    for rx in KEYSIZE_RE:
        m = rx.search(window_text)
        if m and int(m.group(1)) in VALID_SIZES:
            return int(m.group(1))
    return None


# ----------------------------------------------------------------- findings
AES_SIZE_RE = re.compile(r"(?:init|key_?size|key_?len(?:gth)?)\w*\s*[(=:]\s*(128|192|256)\b|aes[-_]?(128|192|256)", re.I)


def find_aes_size(window_text):
    m = AES_SIZE_RE.search(window_text)
    return int(m.group(1) or m.group(2)) if m else None


def make_finding(layer, location, algo, line=None, key_size=None, evidence="", extra=None, purpose=None):
    c = classify(algo, key_size)
    if purpose:
        c["purpose"] = purpose
        if purpose == "signature":
            c["hndl"] = False
            if c["severity"] == "HIGH" and c["quantum_status"] == _QVULN:
                c["severity"] = "MEDIUM"
    f = {"layer": layer, "location": location, "line": line, "algorithm": c["algorithm"], "base_algorithm": c["base"],
         "key_size": key_size, "primitive": c["primitive"], "severity": c["severity"],
         "quantum_status": c["quantum_status"], "purpose": c["purpose"], "hndl": c["hndl"],
         "pqc_target": c["pqc_target"], "oid": c["oid"], "rationale": c["rationale"],
         "classical_bits": c["classical_bits"], "nist_quantum_level": c["nist_quantum_level"],
         "evidence": (evidence or "")[:200], "meta": extra or {}}
    return f


def mark_tier0(findings, patterns):
    pats = [p.strip().lower() for p in patterns if p and p.strip()]
    for f in findings:
        f["tier0"] = bool(pats) and any(p in f["location"].lower() for p in pats)
    return findings


def dedupe(findings):
    sized = {(f["layer"], f["location"], f["base_algorithm"]) for f in findings if f["key_size"]}
    findings = [f for f in findings if not (f["key_size"] is None and f["evidence"].startswith(("import ", "from ", "#include", "using "))
                                           and (f["layer"], f["location"], f["base_algorithm"]) in sized)]
    seen, out = set(), []
    for f in findings:
        k = (f["layer"], f["location"], f["line"], f["algorithm"], f["evidence"][:60])
        if k not in seen:
            seen.add(k); out.append(f)
    return out


def summarize(findings, retention_years=10, migration_years=5, crqc_years=10):
    """Quantum-readiness score (0-100), counts and Mosca-inequality HNDL exposure."""
    mosca = (retention_years + migration_years) > crqc_years
    uniq = {}
    for f in findings:
        uniq.setdefault((f["layer"], f["location"], f["algorithm"]), f)
    for f in findings:
        base = SEV_RISK[f["severity"]]
        if f["hndl"] and mosca: base = min(100, base + 15)
        if f.get("tier0") and f["severity"] in ("CRITICAL", "HIGH"): base = 100
        f["risk"] = base
    counts = {s: 0 for s in SEVERITIES}
    layers = {l: {s: 0 for s in SEVERITIES} for l in ("source", "binary", "tls")}
    for f in findings:
        counts[f["severity"]] += 1
        layers[f["layer"]][f["severity"]] += 1
    if uniq:
        score = sum(SEV_POINTS[f["severity"]] for f in uniq.values()) / len(uniq)
    else:
        score = None
    hndl_assets = [f for f in uniq.values() if f["hndl"]]
    if score is not None and mosca and hndl_assets:
        score = max(0.0, score - min(15, 3 * len(hndl_assets)))
    return {"quantum_readiness_score": None if score is None else round(score, 1),
            "total_assets": len(uniq), "total_findings": len(findings), "counts": counts, "layers": layers,
            "hndl_exposed": bool(mosca and hndl_assets), "hndl_asset_count": len(hndl_assets),
            "tier0_at_risk": sum(1 for f in uniq.values() if f.get("tier0") and f["severity"] in ("CRITICAL", "HIGH")),
            "mosca": {"retention_years": retention_years, "migration_years": migration_years,
                      "crqc_years": crqc_years, "violated": mosca}}


def gate_evaluate(findings, fail_on=("CRITICAL",)):
    bad = [f for f in findings if f["severity"] in fail_on]
    return {"status": "FAILED" if bad else "PASSED", "exit_code": 1 if bad else 0, "fail_on": list(fail_on),
            "violations": [{"location": f["location"], "line": f["line"], "algorithm": f["algorithm"],
                            "severity": f["severity"], "message": f"{f['algorithm']}: {f['rationale']}",
                            "fix": f["pqc_target"]} for f in bad]}


_PATH_RE = re.compile(r"^[<]?[\w.\-/]+[>]?$")


def string_algos(s):
    """String literal matcher incl. import paths such as crypto/md5 or <openssl/md5.h>."""
    out = algos_from_string(s)
    if not out and s and len(s) < 64 and ("/" in s or "." in s) and _PATH_RE.match(s):
        out = algos_from_identifier(s.strip("<>"))
    return out
