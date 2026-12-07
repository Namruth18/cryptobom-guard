import os, sys, io, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ownership import parse_rules, assign_owners, rel_path
from scanner_engine import perform_scan
from cbom_builder import build_cbom, validate_cbom
from rules import summarize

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
