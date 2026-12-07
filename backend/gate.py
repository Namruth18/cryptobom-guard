#!/usr/bin/env python3
"""CI/CD policy gate: fails the build when a change introduces a deprecated algorithm.
Usage: python backend/gate.py --base origin/main            (only lines added since base)
       python backend/gate.py --path . --fail-on CRITICAL,HIGH   (whole tree)"""
import argparse, json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner_engine import ScanCtx, scan_bytes, scan_dir
from rules import dedupe, gate_evaluate


def added_lines(base):
    out = subprocess.run(["git", "diff", "--unified=0", "--no-color", "--diff-filter=AM", f"{base}...HEAD"],
                         capture_output=True, text=True, check=True).stdout
    files, cur = {}, None
    for ln in out.splitlines():
        if ln.startswith("+++ b/"): cur = ln[6:]; files[cur] = set()
        elif ln.startswith("@@") and cur:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", ln)
            s, n = int(m.group(1)), int(m.group(2) or 1)
            files[cur].update(range(s, s + n))
    return files


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", default="."); ap.add_argument("--base"); ap.add_argument("--fail-on", default="CRITICAL")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    ctx = ScanCtx()
    if a.base:
        changed = added_lines(a.base)
        for fp, lines in changed.items():
            if os.path.isfile(fp):
                with open(fp, "rb") as fh: scan_bytes(ctx, fp, fh.read())
        findings = [f for f in dedupe(ctx.findings) if f["line"] is None or f["line"] in changed.get(f["location"], ())]
    else:
        scan_dir(ctx, a.path); findings = dedupe(ctx.findings)
    res = gate_evaluate(findings, [s.strip().upper() for s in a.fail_on.split(",")])
    if a.json: print(json.dumps(res, indent=2))
    else:
        for v in res["violations"]:
            loc = f"{v['location']}:{v['line']}" if v["line"] else v["location"]
            print(f"{v['severity']}: {loc}: {v['message']} -> use {v['fix']}")
            if os.environ.get("GITHUB_ACTIONS"):
                print(f"::error file={v['location']},line={v['line'] or 1}::{v['algorithm']} is not allowed ({v['message']})")
        print(f"CryptoBOM gate: {res['status']} ({len(res['violations'])} violation(s))")
    return res["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
