import React, { useMemo, useState } from "react";
import { postJSON } from "../api.js";

function Node({ k, v, depth = 0 }) {
  const [open, setOpen] = useState(depth < 1);
  const isObj = v !== null && typeof v === "object";
  const label = k !== undefined && <span className="k">{JSON.stringify(k)}: </span>;
  if (!isObj) return <div>{label}<span className={typeof v === "string" ? "s" : "n"}>{JSON.stringify(v)}</span></div>;
  const entries = Array.isArray(v) ? v.map((x, i) => [i, x]) : Object.entries(v);
  return (
    <details open={open} onToggle={(e) => setOpen(e.target.open)}>
      <summary>{label}{Array.isArray(v) ? `[${entries.length}]` : `{${entries.length}}`}</summary>
      {open && <div className="kids">{entries.slice(0, 300).map(([kk, vv]) => <Node key={kk} k={Array.isArray(v) ? undefined : kk} v={vv} depth={depth + 1} />)}
        {entries.length > 300 && <div>… {entries.length - 300} more (download the file for everything)</div>}</div>}
    </details>
  );
}

export default function CbomViewer({ result }) {
  const [raw, setRaw] = useState(false), [val, setVal] = useState(null), [busy, setBusy] = useState(false);
  const stats = useMemo(() => { const m = {}; (result?.cbom.components || []).forEach((c) => { const t = c.cryptoProperties?.assetType || c.type; m[t] = (m[t] || 0) + 1; }); return m; }, [result]);
  if (!result) return <div className="wrap"><div className="panel empty"><h2>No CBOM yet</h2><p className="muted">Run a scan to generate the cryptographic bill of materials.</p></div></div>;
  const text = JSON.stringify(result.cbom, null, 2);
  const download = () => { const url = URL.createObjectURL(new Blob([text], { type: "application/vnd.cyclonedx+json" })); const a = document.createElement("a"); a.href = url; a.download = "cbom.json"; a.click(); URL.revokeObjectURL(url); };
  const validate = async () => { setBusy(true); try { setVal(await postJSON("/api/cbom/validate", { cbom: result.cbom })); } catch (e) { setVal({ valid: false, errors: [e.message] }); } finally { setBusy(false); } };
  return (
    <div className="wrap"><section className="panel">
      <header><h2>Cryptographic bill of materials</h2><p>A standard CycloneDX 1.6 inventory of every algorithm, certificate, protocol and library found. Share it with auditors or import it into other security tools.</p></header>
      <div className="row" style={{ marginBottom: 14 }}>{Object.entries(stats).map(([k, n]) => <span key={k} className="tag">{n} {k.replace(/-/g, " ")}</span>)}<span className="tag mono">{result.cbom.serialNumber}</span></div>
      <div className="row" style={{ marginBottom: 16 }}>
        <button className="btn" onClick={download}>Download cbom.json</button>
        <a className="btn ghost" href={`/api/scan/${result.scan_id}/export?fmt=sarif`} download>Download SARIF</a>
        <a className="btn ghost" href={`/api/scan/${result.scan_id}/export?fmt=csv`} download>Download CSV</a>
        <button className="btn ghost" disabled={busy} onClick={validate}>{busy ? "Checking…" : "Check against the CycloneDX 1.6 schema"}</button>
        <button className="btn ghost" onClick={() => setRaw(!raw)}>{raw ? "Tree view" : "Raw JSON"}</button>
        {val && <span className={"status-pill " + (val.valid ? "ok" : "bad")} role="status">{val.valid ? "Schema valid" : "Not valid"}</span>}
      </div>
      {val && !val.valid && <div className="err" style={{ marginBottom: 14 }}>{val.errors.join("\n")}</div>}
      {raw ? <pre className="code" style={{ maxHeight: 560 }}>{text.length > 400000 ? text.slice(0, 400000) + "\n… truncated, download for the full file" : text}</pre> : <div className="tree"><Node v={result.cbom} /></div>}
    </section></div>
  );
}
