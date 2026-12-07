import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import history, pytest


@pytest.fixture(autouse=True)
def _db(monkeypatch, tmp_path):
    monkeypatch.setattr(history, "DB", str(tmp_path / "t.db"))
from scanner_engine import perform_scan
from rules import summarize


def mk(sid, created, code, target="svc"):
    raw = perform_scan(code=code, filename="a.py")
    return {"scan_id": sid, "created": created, "target": target, "owner": "", "summary": summarize(raw["findings"]),
            "findings": raw["findings"], "certificates": [], "libraries": [], "tls": [], "warnings": [], "files_scanned": 1}


def test_progress_and_compare():
    v1 = mk("s1", "2026-12-01T10:00:00", "import hashlib\nhashlib.md5(b'x')\nhashlib.sha1(b'y')\n")
    v2 = mk("s2", "2026-12-02T10:00:00", "import hashlib\nhashlib.sha256(b'x')\nhashlib.sha1(b'y')\n")
    v3 = mk("s3", "2026-12-03T10:00:00", "import hashlib\nhashlib.sha256(b'x')\nhashlib.sha256(b'y')\n")
    for v in (v1, v2, v3): history.save(v)
    series = history.list_scans("svc")
    assert [s["id"] for s in series] == ["s1", "s2", "s3"]
    assert series[0]["score"] < series[1]["score"] < series[2]["score"] and series[2]["critical"] == 0
    c = history.compare("s1", "s3")
    assert c["score_delta"] > 0 and c["fixed_count"] == 2 and c["new_count"] == 0 and c["counts_delta"]["CRITICAL"] == -2
    assert {f["algorithm"] for f in c["fixed"]} == {"MD5", "SHA-1"}
    assert history.get("s2")["target"] == "svc" and history.targets()[0]["n"] == 3
    assert history.delete("s2") and history.get("s2") is None and history.compare("s1", "nope") is None
