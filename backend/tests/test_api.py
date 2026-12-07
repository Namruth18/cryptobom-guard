import io, os, sys, zipfile, subprocess, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient
from main import app
c = TestClient(app)
VULN = b'import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nhashlib.md5(b"x")\nrsa.generate_private_key(65537, key_size=1024)\n'


def scan(**kw):
    r = c.post("/api/scan", **kw); assert r.status_code == 200, r.text; return r.json()


def test_full_flow_and_cbom_schema():
    d = scan(files=[("files", ("auth_service.py", VULN)), ("files", ("legacy.java", b'MessageDigest.getInstance("SHA-1");'))],
             data={"owner": "payments-team", "tier0": "auth", "hosts": ""})
    s = d["summary"]
    assert s["counts"]["CRITICAL"] >= 3 and s["quantum_readiness_score"] < 50
    assert any(f["tier0"] for f in d["findings"] if "auth" in f["location"])
    v = c.post("/api/cbom/validate", json={"cbom": d["cbom"]}).json()
    assert v["valid"], v
    assert d["cbom"]["specVersion"] == "1.6" and d["cbom"]["metadata"]["component"]["supplier"]["name"] == "payments-team"
    assert c.get(f"/api/scan/{d['scan_id']}/cbom").json()["bomFormat"] == "CycloneDX"
    g = c.post("/api/gate", json={"scan_id": d["scan_id"]}).json()
    assert g["status"] == "FAILED" and g["exit_code"] == 1
    rem = c.post("/api/remediate", json={"scan_id": d["scan_id"]}).json()
    assert "X25519MLKEM768" in rem["configs"]["nginx"] and rem["code_fixes"] and rem["pr"]["files"]
    rem2 = c.post("/api/remediate", json={"cbom": d["cbom"]}).json()   # CBOM-as-input path from the spec
    assert len(rem2["code_fixes"]) >= 3


def test_tls_cert_cbom_validates():
    import test_scanner as ts, threading, socket, ssl, tempfile
    from cryptography.hazmat.primitives import serialization
    key, cert = ts.make_cert(2048)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    d = scan(files=[("files", ("srv.pem", pem))])
    assert d["certificates"] and c.post("/api/cbom/validate", json={"cbom": d["cbom"]}).json()["valid"]


def test_errors_and_zip():
    assert c.post("/api/scan", data={}).status_code == 400
    assert c.post("/api/scan/tls", json={"hosts": ["bad host;ls"]}).status_code == 200  # reported as warning, not crash
    assert c.post("/api/scan/repo", json={"url": "file:///etc"}).status_code == 400
    assert c.get("/api/scan/nope").status_code == 404
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf: zf.writestr("a/b.py", VULN)
    d = scan(files=[("files", ("proj.zip", z.getvalue()))])
    assert any("proj.zip!/a/b.py" == f["location"] for f in d["findings"])


def test_pr_requires_valid_token():
    d = scan(files=[("files", ("a.py", VULN))])
    r = c.post("/api/pr", json={"scan_id": d["scan_id"], "repo": "octocat/Hello-World", "token": "invalid"})
    assert r.status_code == 400 and "401" in r.json()["detail"]
    assert c.post("/api/pr", json={"scan_id": d["scan_id"], "repo": "bad", "token": "x"}).status_code == 400


def test_gate_cli_diff(tmp_path):
    run = lambda *a: subprocess.run(a, cwd=tmp_path, check=True, capture_output=True, text=True)
    run("git", "init", "-q", "-b", "main"); run("git", "config", "user.email", "t@t"); run("git", "config", "user.name", "t")
    (tmp_path / "old.py").write_text("import hashlib\nhashlib.md5(b'legacy')\n")
    run("git", "add", "."); run("git", "commit", "-qm", "base")
    run("git", "checkout", "-qb", "feat")
    (tmp_path / "new.py").write_text("import hashlib\nx = hashlib.sha1(b'new')\n")
    run("git", "add", "."); run("git", "commit", "-qm", "feat")
    gate = os.path.join(os.path.dirname(__file__), "..", "gate.py")
    r = subprocess.run([sys.executable, gate, "--base", "main"], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 1 and "new.py:2" in r.stdout and "old.py" not in r.stdout   # legacy code is not blamed on the PR
    (tmp_path / "new.py").write_text("import hashlib\nx = hashlib.sha256(b'new')\n")
    run("git", "commit", "-qam", "fix")
    assert subprocess.run([sys.executable, gate, "--base", "main"], cwd=tmp_path, capture_output=True).returncode == 0
