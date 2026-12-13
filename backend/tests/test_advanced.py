import csv, io, json, os, sys, zipfile
sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from fastapi.testclient import TestClient
import main, history
c = TestClient(main.app)


@pytest.fixture(autouse=True)
def _db(monkeypatch, tmp_path): monkeypatch.setattr(history, "DB", str(tmp_path / "t.db"))


def zipf(files):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        for k, v in files.items(): zf.writestr(k, v)
    return z.getvalue()


def test_ignore_globs_and_size_limit():
    z = zipf({"app/a.py": "import hashlib\nhashlib.md5(b'')", "tests/t.py": "import hashlib\nhashlib.sha1(b'')", "gen/big.py": "import hashlib\nhashlib.md5(b'')\n" + "#" * 1_200_000})
    d = c.post("/api/scan", files=[("files", ("p.zip", z))], data={"ignore_globs": "tests/\n*.generated.py", "max_file_mb": "1"}).json()
    locs = {f["location"] for f in d["findings"]}
    assert "p.zip!/app/a.py" in locs and not any("tests/" in l for l in locs) and not any("big.py" in l for l in locs)
    assert any("exceeds the 1 MB limit" in w for w in d["warnings"]) and d["files_ignored"] >= 1


def test_exports_csv_sarif():
    d = c.post("/api/scan", files=[("files", ("a.py", b"import hashlib\nhashlib.md5(b'x')\nhashlib.sha256(b'y')\n"))]).json()
    rows = list(csv.DictReader(io.StringIO(c.get(f"/api/scan/{d['scan_id']}/export?fmt=csv").text)))
    assert {r["algorithm"] for r in rows} == {"MD5", "SHA-256"} and rows[0]["line"] in ("2", "3")
    s = c.get(f"/api/scan/{d['scan_id']}/export?fmt=sarif").json()
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and len(run["results"]) == 1                       # SAFE items are not reported as issues
    r = run["results"][0]
    assert r["level"] == "error" and r["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"] == "CBG/MD5"
    assert c.get(f"/api/scan/{d['scan_id']}/export?fmt=xml").status_code == 400


def test_system_status():
    chk = {x["id"]: x for x in c.get("/api/system").json()}
    assert chk["tree-sitter-rust"]["ok"] and chk["cyclonedx"]["ok"] and chk["scapy"]["ok"] and chk["history"]["ok"] and chk["git"]["ok"]
    assert "capture" in chk and "openssl" in chk and all("detail" in v for v in chk.values())


def test_csv_blocks_formula_injection():
    import exporters
    r = {"findings": [{"severity": "HIGH", "algorithm": "RSA", "layer": "source", "owner": "=cmd|' /C calc'!A0", "location": "x", "line": 1, "quantum_status": "q", "hndl": True, "pqc_target": "", "oid": "", "rationale": "", "evidence": "+1+1"}]}
    row = list(csv.reader(io.StringIO(exporters.to_csv(r))))[1]
    assert row[3].startswith("'=") and row[11].startswith("'+")
