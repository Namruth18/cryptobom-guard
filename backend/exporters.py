"""Export formats: CSV (spreadsheets) and SARIF 2.1.0 (GitHub / GitLab code scanning, VS Code SARIF viewer)."""
import csv, io
from ownership import rel_path

LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
SECSEV = {"CRITICAL": "9.5", "HIGH": "7.5", "MEDIUM": "5.0", "LOW": "2.0"}
COLS = ["severity", "algorithm", "layer", "owner", "location", "line", "quantum_status", "hndl", "pqc_target", "oid", "rationale", "evidence"]


def to_csv(result):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(COLS)
    for f in result["findings"]:
        row = [f.get(c, "") for c in COLS]
        w.writerow(["'" + str(v) if isinstance(v, str) and v[:1] in "=+-@" else v for v in row])    # block spreadsheet formula injection
    return out.getvalue()


def to_sarif(result):
    rules, seen, results = [], {}, []
    for f in result["findings"]:
        if f["severity"] == "SAFE": continue
        rid = "CBG/" + f["algorithm"].replace(" ", "-")
        if rid not in seen:
            seen[rid] = len(rules)
            rules.append({"id": rid, "name": f["algorithm"], "shortDescription": {"text": f"{f['algorithm']} ({f['quantum_status']})"},
                          "fullDescription": {"text": f["rationale"] or f["algorithm"]},
                          "help": {"text": f"Recommended replacement: {f['pqc_target'] or 'n/a'}"},
                          "properties": {"security-severity": SECSEV[f["severity"]], "tags": ["cryptography", "post-quantum", f["layer"]]}})
        loc = {"artifactLocation": {"uri": rel_path(f["location"], f["layer"]) if f["layer"] != "tls" else f["location"]}}
        loc["region"] = {"startLine": f["line"] or 1}
        results.append({"ruleId": rid, "ruleIndex": seen[rid], "level": LEVEL[f["severity"]],
                        "message": {"text": f"{f['algorithm']}: {f['rationale']} Use {f['pqc_target'] or 'a stronger algorithm'}."},
                        "locations": [{"physicalLocation": loc}], "properties": {"layer": f["layer"], "owner": f.get("owner", ""), "hndl": f["hndl"]}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "CryptoBOM-Guard", "version": "1.0.0", "informationUri": "https://cyclonedx.org/capabilities/cbom/", "rules": rules}},
                      "results": results}]}
