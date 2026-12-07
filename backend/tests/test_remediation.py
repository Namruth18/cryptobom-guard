import io, os, sys, zipfile
sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from mock_git import Mock
from remediator import fix_for, remediate, create_github_pr, create_gitlab_mr, preview_fixes
from scanner_engine import perform_scan

PY = "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\ndef h(p):\n    return hashlib.md5(p).hexdigest()\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\nok = hashlib.sha256(b'')\n"
JAVA = 'class A { void f() throws Exception {\n MessageDigest.getInstance("SHA-1");\n KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n g.initialize(1024);\n SSLContext.getInstance("TLSv1");\n}}\n'
GO = 'package main\nfunc f(){ rsa.GenerateKey(rand.Reader, 1024); c := &tls.Config{MinVersion: tls.VersionTLS10} }\n'
NGINX = "server {\n  ssl_protocols SSLv3 TLSv1 TLSv1.1 TLSv1.2;\n}\n"
LEGACY_ONLY = "ssl_protocols SSLv3 TLSv1;\n"
DOCKER = "FROM alpine\nRUN openssl genrsa -out k.pem 1024\n"
REPO = {"src/auth.py": PY, "src/A.java": JAVA, "svc/main.go": GO, "conf/nginx.conf": NGINX, "Dockerfile": DOCKER, "README.md": "hi"}


def zip_scan():
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        for p in ("src/auth.py", "src/A.java", "svc/main.go", "conf/nginx.conf", "Dockerfile"): zf.writestr("proj/" + p, REPO[p])
    return perform_scan(files=[("proj.zip", z.getvalue())])["findings"]


def fx(path, text, algo_pred):
    raw = perform_scan(files=[(path, text.encode())])["findings"]
    f = next(x for x in raw if algo_pred(x))
    return fix_for(path, text.split("\n"), f)


def test_fix_rules_each_language():
    assert "hashlib.sha256(p)" in fx("a.py", PY, lambda f: f["algorithm"] == "MD5")["after"]
    assert "key_size=3072" in fx("a.py", PY, lambda f: f["base_algorithm"] == "RSA")["after"]
    assert 'getInstance("SHA-256")' in fx("A.java", JAVA, lambda f: f["algorithm"] == "SHA-1")["after"]
    r = fx("A.java", JAVA, lambda f: f["base_algorithm"] == "RSA"); assert r["index"] == 3 and "initialize(3072)" in r["after"]
    assert '"TLSv1.2"' in fx("A.java", JAVA, lambda f: f["algorithm"] == "TLSv1.0")["after"]
    assert "GenerateKey(rand.Reader, 3072)" in fx("m.go", GO, lambda f: f["base_algorithm"] == "RSA")["after"]
    assert "tls.VersionTLS12" in fx("m.go", GO, lambda f: f["algorithm"] == "TLSv1.0")["after"]
    n = fx("nginx.conf", NGINX, lambda f: f["algorithm"] == "SSLv3")["after"]; assert n.strip() == "ssl_protocols TLSv1.2;"
    assert fx("nginx.conf", LEGACY_ONLY, lambda f: f["algorithm"] == "SSLv3")["after"].strip() == "ssl_protocols TLSv1.2 TLSv1.3;"
    assert "1024" not in fx("Dockerfile", DOCKER, lambda f: f["base_algorithm"] == "RSA")["after"]
    assert fix_for("a.py", ["x = hashlib.sha256(1)"], {"line": 1, "algorithm": "MD5", "base_algorithm": "MD5"}) is None   # nothing to change -> no edit


def test_github_pr_applies_verified_fixes():
    m = Mock(REPO)
    try:
        f = zip_scan()
        plan = remediate(f)
        res = create_github_pr("o/r", "tok", plan["pr"], findings=f, apply_fixes=True, api_base=m.url)
        b = m.branches[plan["pr"]["branch"]]
        assert "hashlib.sha256(p)" in b["src/auth.py"] and "key_size=3072" in b["src/auth.py"] and "hashlib.sha256(b'')" in b["src/auth.py"]
        assert "initialize(3072)" in b["src/A.java"] and 'getInstance("SHA-256")' in b["src/A.java"]
        assert "tls.VersionTLS12" in b["svc/main.go"] and "ssl_protocols TLSv1.2;" in b["conf/nginx.conf"] and "3072" in b["Dockerfile"]
        assert b["README.md"] == "hi" and "pqc-tls/nginx-pqc-tls.conf" in b and "CRYPTO_REMEDIATION.md" in b
        assert m.branches["main"]["src/auth.py"] == PY, "base branch must stay untouched"
        assert res["url"].endswith("/pull/7") and len(res["fixes_applied"]) >= 8
        assert "Automatic code fixes applied" in m.prs[0]["body"]
        assert res["provider"] == "github"
    finally: m.close()


def test_changed_repo_file_is_never_edited():
    m = Mock({**REPO, "src/auth.py": "# somebody rewrote this\nimport hashlib\nx = 1\n"})
    try:
        f = zip_scan(); plan = remediate(f)
        res = create_github_pr("o/r", "tok", plan["pr"], findings=f, apply_fixes=True, api_base=m.url)
        assert m.branches[plan["pr"]["branch"]]["src/auth.py"].startswith("# somebody rewrote")
        assert any("differs" in s["reason"] for s in res["fixes_skipped"])
    finally: m.close()


def test_without_apply_fixes_only_configs():
    m = Mock(REPO)
    try:
        f = zip_scan(); plan = remediate(f)
        create_github_pr("o/r", "tok", plan["pr"], findings=f, apply_fixes=False, api_base=m.url)
        assert m.branches[plan["pr"]["branch"]]["src/auth.py"] == PY
    finally: m.close()


def test_gitlab_merge_request():
    m = Mock({**REPO, "CRYPTO_REMEDIATION.md": "old"})
    try:
        f = zip_scan(); plan = remediate(f)
        res = create_gitlab_mr("grp/sub/proj", "tok", plan["pr"], findings=f, apply_fixes=True, gitlab_url=m.url)
        acts = {a["file_path"]: a["action"] for a in m.commits[0]["actions"]}
        assert acts["CRYPTO_REMEDIATION.md"] == "update" and acts["pqc-tls/nginx-pqc-tls.conf"] == "create" and acts["src/auth.py"] == "update"
        assert "hashlib.sha256(p)" in m.branches[plan["pr"]["branch"]]["src/auth.py"]
        assert res["provider"] == "gitlab" and res["url"].endswith("/mr/3") and m.prs[0]["target_branch"] == "main"
    finally: m.close()


def test_api_endpoint_both_providers(monkeypatch):
    from fastapi.testclient import TestClient
    import main
    c = TestClient(main.app); m = Mock(REPO)
    try:
        monkeypatch.setenv("CRYPTOBOM_GITHUB_API", m.url)
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as zf: zf.writestr("proj/src/auth.py", PY)
        d = c.post("/api/scan", files=[("files", ("proj.zip", z.getvalue()))]).json()
        r = c.post("/api/pr", json={"scan_id": d["scan_id"], "repo": "o/r", "token": "t", "apply_fixes": True}).json()
        assert r["provider"] == "github" and len(r["fixes_applied"]) == 2
        r = c.post("/api/pr", json={"scan_id": d["scan_id"], "repo": "g/p", "token": "t", "provider": "gitlab", "gitlab_url": m.url, "apply_fixes": True}).json()
        assert r["provider"] == "gitlab"
        rem = c.post("/api/remediate", json={"scan_id": d["scan_id"]}).json()
        assert any(x["rule"].startswith("hashlib") for x in rem["auto_fixes"])
        assert c.post("/api/pr", json={"scan_id": d["scan_id"], "repo": "bad", "token": "t"}).status_code == 400
    finally: m.close()
