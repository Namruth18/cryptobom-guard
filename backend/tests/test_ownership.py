import os, sys, io, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ownership import parse_rules, assign_owners, rel_path
from scanner_engine import perform_scan
from cbom_builder import build_cbom, validate_cbom
from rules import make_finding, summarize

CO = "* @platform\n/payments/ @payments-team\n*.go @go-guild\n/auth/ @identity @sec\n"


def test_codeowners_semantics():
    f = [{"location": p, "layer": "source"} for p in
         ["payments/a.py", "x.zip!/auth/login.py", "repo:svc/main.go", "readme.py", "payments/sub/b.go"]]
    assign_owners(f, [], "", CO, "default")
    assert [x["owner"] for x in f] == ["@payments-team", "@identity, @sec", "@go-guild", "@platform", "@go-guild"]
    assert rel_path("MCA.zip!/backend/x.py") == "backend/x.py" and rel_path("myrepo:src/a.py") == "src/a.py"


def test_user_rules_override_and_hosts():
    f = [{"location": "payments/a.py", "layer": "source"}, {"location": "api.bank.com:443", "layer": "tls"}]
    assign_owners(f, [], "payments/ = Risk Team\n*.bank.com = NetOps", CO, "d")
    assert f[0]["owner"] == "Risk Team" and f[1]["owner"] == "NetOps"


def test_end_to_end_owner_in_cbom():
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("CODEOWNERS", CO)
        zf.writestr("payments/p.py", "import hashlib\nhashlib.md5(b'x')\n")
        zf.writestr("auth/a.py", "import hashlib\nhashlib.sha1(b'x')\n")
    raw = perform_scan(files=[("proj.zip", z.getvalue())], default_owner="fallback")
    assert raw["codeowners_found"]
    by = {f["location"]: f["owner"] for f in raw["findings"]}
    assert by["proj.zip!/payments/p.py"] == "@payments-team" and by["proj.zip!/auth/a.py"] == "@identity, @sec"
    res = {**raw, "summary": summarize(raw["findings"])}
    cbom = build_cbom(res, "t", "fallback")
    md5 = next(c for c in cbom["components"] if c["name"] == "MD5")
    assert {"name": "cryptobom:owners", "value": "@payments-team"} in md5["properties"]
    assert "owner: @payments-team" in md5["evidence"]["occurrences"][0]["additionalContext"]
    assert validate_cbom(cbom)["valid"]


def test_cbom_preserves_static_protocol_and_network_findings():
    static = make_finding("config", "nginx.conf", "TLSv1.0", 3, evidence="ssl_protocols TLSv1.0;")
    network = make_finding("tls", "api.example.test:443", "TLSv1.3", evidence="Passive TLSv1.3 observation")
    openssl = make_finding("binary", "app.bin", "RSA", evidence="Embedded OpenSSL 1.0.2k is end-of-life",
                           extra={"library": "openssl 1.0.2k"})
    openssl.update(algorithm="OpenSSL 1.0.2k (EOL)", base_algorithm="OpenSSL", primitive="other",
                   severity="HIGH", rationale="End-of-life OpenSSL", pqc_target="OpenSSL 3.5+")
    findings = [static, network, openssl]
    result = {"findings": findings, "certificates": [], "libraries": [], "tls": [{
        "location": "api.example.test:443", "reachable": True, "versions": {"TLSv1.3": True},
        "negotiated": {"version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256"},
        "group": "X25519", "pq_hybrid": False,
    }], "summary": {"quantum_readiness_score": 50, "hndl_exposed": True}}

    cbom = build_cbom(result)
    props = lambda component: {p["name"]: p["value"] for p in component.get("properties", [])}
    components = cbom["components"]
    protocols = [c for c in components if c.get("cryptoProperties", {}).get("assetType") == "protocol"]
    assert {c["cryptoProperties"]["protocolProperties"]["version"] for c in protocols} >= {"1.0", "1.3"}
    assert any("TLSv1.0" in props(c).get("cryptobom:detected-algorithms", "") for c in protocols)
    assert any(c["name"] == "OpenSSL" and c.get("version") == "1.0.2k" for c in components)
    assert all(any(f["location"] == occurrence["location"]
                   for c in components for occurrence in c.get("evidence", {}).get("occurrences", []))
               for f in findings)
    assert validate_cbom(cbom)["valid"]

    bulk = [make_finding("source", f"src/file-{i}.py", "MD5", 1, evidence="hashlib.md5(data)")
            for i in range(205)]
    result["findings"] = bulk
    bulk_cbom = build_cbom(result)
    md5 = next(c for c in bulk_cbom["components"] if c["name"] == "MD5")
    assert len(md5["evidence"]["occurrences"]) == len(bulk)
    assert validate_cbom(bulk_cbom)["valid"]
