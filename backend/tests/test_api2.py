import io, os, sys, tempfile, zipfile
sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient
import main, history, pytest


@pytest.fixture(autouse=True)
def _db(monkeypatch, tmp_path):
    monkeypatch.setattr(history, "DB", str(tmp_path / "t.db"))
c = TestClient(main.app)
CODE = lambda body: [("files", ("proj.zip", _zip({"proj/CODEOWNERS": "* @core\n", "proj/app.py": body, "proj/node_modules/x/y.py": "import hashlib\nhashlib.md5(b'')"})))]


def _zip(files):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        for k, v in files.items(): zf.writestr(k, v)
    return z.getvalue()


def test_history_progress_via_api_and_restart():
    d1 = c.post("/api/scan", files=CODE("import hashlib\nhashlib.md5(b'x')\n"), data={"target_name": "shop", "ownership_rules": "app.py = Payments"}).json()
    assert d1["files_ignored"] >= 1 and d1["codeowners_found"] and d1["findings"][0]["owner"] == "Payments"
    d2 = c.post("/api/scan", files=CODE("import hashlib\nhashlib.sha256(b'x')\n"), data={"target_name": "shop"}).json()
    assert d2["summary"]["quantum_readiness_score"] > d1["summary"]["quantum_readiness_score"]
    series = c.get("/api/history", params={"target": "shop"}).json()
    assert [s["id"] for s in series] == [d1["scan_id"], d2["scan_id"]]
    cmp_ = c.get("/api/compare", params={"a": d1["scan_id"], "b": d2["scan_id"]}).json()
    assert cmp_["fixed_count"] == 1 and cmp_["new_count"] == 0 and cmp_["score_delta"] > 0
    main.SCANS.clear()                                                    # simulate a server restart
    assert c.get(f"/api/scan/{d1['scan_id']}").json()["target"] == "shop"  # loaded back from SQLite
    assert c.post("/api/remediate", json={"scan_id": d1["scan_id"]}).status_code == 200
    assert c.get("/api/history/targets").json()[0]["target"] == "shop"
    assert c.delete(f"/api/history/{d1['scan_id']}").status_code == 200 and c.get(f"/api/scan/{d1['scan_id']}").status_code == 404


def test_include_deps_option():
    d = c.post("/api/scan", files=CODE("x=1\n"), data={"include_deps": "true"}).json()
    assert any("node_modules" in f["location"] for f in d["findings"])


def test_capture_errors_are_friendly_and_pcap_upload(tmp_path):
    from test_sniffer import pcap, server_hello
    data = pcap([("10.1.1.1", 443, "10.1.1.2", 5555, server_hello(True, 0x1302, 0x11EC, key_len=1120))], str(tmp_path / "x.pcap"))
    d = c.post("/api/scan", files=[("files", ("traffic.pcap", data))]).json()
    assert d["tls"][0]["pq_hybrid"] is True and d["summary"]["counts"]["HIGH"] == 0
    r = c.post("/api/scan/capture", json={"seconds": 1})
    assert r.status_code in (200, 400)                                    # 400 with a clear message when not privileged
    if r.status_code == 400: assert "administrator" in r.json()["detail"] or "failed" in r.json()["detail"]
    assert c.post("/api/scan/k8s", json={"context": "bad; ctx"}).status_code == 400
