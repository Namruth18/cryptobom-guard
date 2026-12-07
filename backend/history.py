"""Persistent scan history (SQLite) so remediation progress can be tracked and compared over time."""
import gzip, json, os, sqlite3, threading
from ownership import rel_path

DB = os.environ.get("CRYPTOBOM_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "cryptobom.db"))
_lock = threading.Lock()
SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"]


def _conn():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, target TEXT, owner TEXT, created TEXT, score REAL,
                 critical INT, high INT, medium INT, low INT, safe INT, assets INT, hndl INT, payload BLOB)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_target ON scans(target, created)")
    return c


def save(result):
    s, cnt = result["summary"], result["summary"]["counts"]
    blob = gzip.compress(json.dumps(result).encode(), 6)
    with _lock, _conn() as c:
        c.execute("INSERT OR REPLACE INTO scans VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (result["scan_id"], result["target"], result.get("owner", ""), result["created"], s["quantum_readiness_score"],
                   cnt["CRITICAL"], cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["SAFE"], s["total_assets"], int(s["hndl_exposed"]), blob))


def _row(r):
    return {k: r[k] for k in ("id", "target", "owner", "created", "score", "critical", "high", "medium", "low", "safe", "assets")} | {"hndl": bool(r["hndl"])}


def list_scans(target=None, limit=200):
    with _conn() as c:
        q = "SELECT * FROM scans" + (" WHERE target=?" if target else "") + " ORDER BY created ASC LIMIT ?"
        return [_row(r) for r in c.execute(q, ((target, limit) if target else (limit,)))]


def targets():
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT target, COUNT(*) n, MAX(created) last FROM scans GROUP BY target ORDER BY last DESC")]


def get(scan_id):
    with _conn() as c:
        r = c.execute("SELECT payload FROM scans WHERE id=?", (scan_id,)).fetchone()
    return json.loads(gzip.decompress(r["payload"])) if r else None


def delete(scan_id):
    with _lock, _conn() as c:
        return c.execute("DELETE FROM scans WHERE id=?", (scan_id,)).rowcount > 0


def _keys(result):
    return {(f["layer"], rel_path(f["location"], f["layer"]), f["algorithm"]): f for f in result["findings"]}


def compare(a_id, b_id):
    """What changed between an older scan (a) and a newer scan (b)."""
    a, b = get(a_id), get(b_id)
    if not a or not b: return None
    ka, kb = _keys(a), _keys(b)
    brief = lambda f: {"layer": f["layer"], "location": f["location"], "algorithm": f["algorithm"], "severity": f["severity"]}
    risky = lambda f: f["severity"] != "SAFE"          # only risky assets count as progress / regressions
    fixed = [brief(ka[k]) for k in ka.keys() - kb.keys() if risky(ka[k])]
    new = [brief(kb[k]) for k in kb.keys() - ka.keys() if risky(kb[k])]
    order = {s: i for i, s in enumerate(SEVS)}
    fixed.sort(key=lambda x: order[x["severity"]]); new.sort(key=lambda x: order[x["severity"]])
    sa, sb = a["summary"], b["summary"]
    sd = None if sa["quantum_readiness_score"] is None or sb["quantum_readiness_score"] is None else round(sb["quantum_readiness_score"] - sa["quantum_readiness_score"], 1)
    return {"a": {"id": a_id, "created": a["created"], "score": sa["quantum_readiness_score"]},
            "b": {"id": b_id, "created": b["created"], "score": sb["quantum_readiness_score"]},
            "score_delta": sd, "counts_delta": {s: sb["counts"][s] - sa["counts"][s] for s in SEVS},
            "fixed_count": len(fixed), "new_count": len(new), "persisting": len(ka.keys() & kb.keys()),
            "fixed": fixed[:200], "new": new[:200]}
