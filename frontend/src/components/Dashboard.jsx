import React, { useMemo, useRef, useState } from "react";
import { HEX, LABEL, SEVS, plural, trunc } from "../utils.js";
import Seal from "./Seal.jsx";
import Drawer from "./Drawer.jsx";
import MoscaTimeline from "./viz/MoscaTimeline.jsx";
import Treemap from "./viz/Treemap.jsx";
import OwnerHeat from "./viz/OwnerHeat.jsx";
import CertTimeline from "./viz/CertTimeline.jsx";
import TlsCards from "./viz/TlsCards.jsx";
import DependencyGraph from "./viz/DependencyGraph.jsx";

const LAYERS = [["source", "Source and configs"], ["binary", "Compiled programs"], ["tls", "Network and TLS"]];

export default function Dashboard({ result, goScan, advanced }) {
  const [sev, setSev] = useState("ALL"), [layer, setLayer] = useState("ALL"), [owner, setOwner] = useState("ALL"), [algo, setAlgo] = useState("");
  const [q, setQ] = useState(""), [limit, setLimit] = useState(300), [pick, setPick] = useState(null);
  const opener = useRef(null);
  const openRow = (e, f) => { opener.current = e.currentTarget; setPick(f); };
  const owners = useMemo(() => {
    const m = {};
    (result?.findings || []).forEach((f) => { const k = f.owner || "unassigned"; const o = (m[k] ||= { owner: k, CRITICAL: 0, HIGH: 0, MEDIUM: 0, total: 0 }); o.total++; if (f.severity in o) o[f.severity]++; });
    return Object.values(m).sort((a, b) => b.CRITICAL - a.CRITICAL || b.HIGH - a.HIGH || b.total - a.total);
  }, [result]);
  const rows = useMemo(() => {
    if (!result) return [];
    const ql = q.toLowerCase();
    return result.findings.filter((f) => (sev === "ALL" || f.severity === sev) && (layer === "ALL" || f.layer === layer) && (owner === "ALL" || (f.owner || "unassigned") === owner)
      && (!algo || f.algorithm === algo) && (!ql || `${f.location} ${f.algorithm} ${f.evidence}`.toLowerCase().includes(ql)))
      .sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity) || b.risk - a.risk);
  }, [result, sev, layer, owner, algo, q]);

  if (!result) return <div className="wrap"><div className="panel empty"><h2>No scan yet</h2><p className="muted" style={{ margin: "8px 0 16px" }}>Run a scan and the results appear here.</p><button className="btn" onClick={goScan}>Start a scan</button></div></div>;
  const s = result.summary, c = s.counts, m = s.mosca, total = SEVS.reduce((n, k) => n + c[k], 0);
  const head = s.total_assets === 0 ? "No cryptography was found in this scan."
    : s.hndl_exposed ? `${plural(s.hndl_asset_count, "asset")} can be read later by a quantum computer.`
    : c.CRITICAL ? (c.CRITICAL === 1 ? "1 finding uses an algorithm that is already broken." : `${c.CRITICAL} findings use algorithms that are already broken.`) : "No broken or quantum-exposed algorithms were found.";
  const sub = s.hndl_exposed ? `Data that must stay secret for ${m.retention_years} years, plus ${m.migration_years} years to migrate, outlasts the ~${m.crqc_years} years before a quantum computer. Traffic recorded today could be decrypted later.`
    : s.hndl_asset_count ? `Some algorithms are quantum-vulnerable, but your ${m.migration_years}-year migration finishes before a quantum computer is expected.` : "Nothing here depends on key exchange or encryption that a quantum computer can break.";
  const exportBase = `/api/scan/${result.scan_id}/export?fmt=`;

  return (
    <div className="wrap">
      <section className="panel dark hero" aria-label="Summary">
        <Seal score={s.quantum_readiness_score} counts={c} seed={result.scan_id} size={340} />
        <div>
          <h1>{head}</h1>
          <p className="sub">{sub}</p>
          <MoscaTimeline retention={m.retention_years} migration={m.migration_years} crqc={m.crqc_years} />
          <div className="strip" role="group" aria-label="Findings by severity" style={{ marginTop: 18 }}>
            {SEVS.filter((k) => c[k]).map((k) => <button key={k} title={`${LABEL[k]}: ${c[k]}`} aria-label={`Show ${LABEL[k]} findings`} onClick={() => { setSev(k); document.getElementById("inventory")?.scrollIntoView(); }} style={{ flex: c[k] / total, background: HEX[k] }} />)}
          </div>
          <div className="strip-legend">{SEVS.map((k) => <button key={k} onClick={() => { setSev(k); document.getElementById("inventory")?.scrollIntoView(); }}><i className="sq" style={{ background: HEX[k] }} />{LABEL[k]} <b>{c[k]}</b></button>)}</div>
          <div className="facts"><span><b>{s.total_assets}</b> assets in {result.files_scanned} files</span><span>Project <b>{result.target}</b></span>{s.tier0_at_risk > 0 && <span><b>{s.tier0_at_risk}</b> Tier-0 assets at risk</span>}{result.files_ignored > 0 && <span>{result.files_ignored} dependency or generated files skipped</span>}</div>
        </div>
      </section>

      {result.warnings.length > 0 && <div className="note"><b>Scan notes</b><ul style={{ margin: "6px 0 0", paddingLeft: 20 }}>{result.warnings.slice(0, 6).map((w, i) => <li key={i}>{trunc(w, 220)}</li>)}</ul>{result.warnings.length > 6 && <p className="small">{result.warnings.length - 6} more.</p>}</div>}
      {result.k8s && <div className="ok-note">Kubernetes: {result.k8s.ingresses} ingresses, {result.k8s.tls_secrets} TLS secrets, {result.k8s.configmaps} TLS settings, {result.k8s.images.length} images, {result.k8s.hosts.length} hosts tested.</div>}
      {result.capture && <div className="ok-note">Passive capture: {result.capture.packets} packets, {result.capture.flows} TLS handshakes in {result.capture.seconds} seconds.</div>}

      <div className="grid g2">
        <section className="panel"><header><h2>What is in use</h2><p>Each tile is an algorithm. Size is how often it appears; colour is its worst severity. Click a tile to filter the inventory.</p></header>
          <Treemap findings={result.findings} active={algo} onPick={(a) => { setAlgo(a); setLimit(300); if (a) document.getElementById("inventory")?.scrollIntoView(); }} /></section>
        <section className="panel layers"><header><h2>Where it lives</h2><p>Findings by the layer they were found in.</p></header>
          {LAYERS.map(([k, label]) => { const t = SEVS.reduce((n, x) => n + s.layers[k][x], 0); const max = Math.max(1, ...LAYERS.map(([kk]) => SEVS.reduce((n, x) => n + s.layers[kk][x], 0)));
            return <div className="lrow" key={k}><span>{label}</span><div className="bar" style={{ width: `${(t / max) * 100}%`, minWidth: t ? 6 : 0 }}>{SEVS.map((x) => s.layers[k][x] > 0 && <span key={x} title={`${LABEL[x]}: ${s.layers[k][x]}`} style={{ width: `${(s.layers[k][x] / t) * 100}%`, background: HEX[x] }} />)}</div><b className="mono">{t}</b></div>; })}
        </section>
      </div>

      <section className="panel"><header><h2>Constellation</h2><p>Files and hosts (rings) linked to the algorithms they use (filled). Drag to rearrange, scroll to zoom. The 30 riskiest locations are shown.</p></header>
        <DependencyGraph findings={result.findings} /></section>

      <div className="grid g2">
        {owners.length > 0 && <section className="panel"><header><h2>Who owns the risk</h2><p>Owners come from your rules, the repository's CODEOWNERS file, or the default owner. Click a name to filter.</p></header>
          <OwnerHeat owners={owners} active={owner} onPick={(o) => { setOwner(o); setLimit(300); if (o !== "ALL") document.getElementById("inventory")?.scrollIntoView(); }} /></section>}
        {result.certificates.length > 0 && <section className="panel"><header><h2>Certificates</h2><p>Time left before each certificate expires.</p></header><CertTimeline certs={result.certificates} /></section>}
      </div>

      {result.tls.length > 0 && <section className="panel"><header><h2>Network endpoints</h2><p>Protocol versions accepted, the cipher and key exchange in use, and whether a hybrid post-quantum key exchange is active.</p></header><TlsCards tls={result.tls} /></section>}

      <section className="panel" id="inventory"><header><h2>Inventory</h2><p>{rows.length} of {result.findings.length} findings. Select a row for details.</p></header>
        <div className="filters">
          <div className="seg" role="group" aria-label="Severity">{["ALL", ...SEVS].map((k) => <button key={k} aria-pressed={sev === k} onClick={() => { setSev(k); setLimit(300); }}>{k === "ALL" ? "All" : LABEL[k]}</button>)}</div>
          <select aria-label="Layer" value={layer} onChange={(e) => setLayer(e.target.value)}><option value="ALL">All layers</option>{LAYERS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
          <select aria-label="Owner" value={owner} onChange={(e) => setOwner(e.target.value)}><option value="ALL">All owners</option>{owners.map((o) => <option key={o.owner} value={o.owner}>{o.owner}</option>)}</select>
          {algo && <button className="btn sm ghost" onClick={() => setAlgo("")}>Algorithm: {algo} ×</button>}
          <input type="text" aria-label="Search findings" placeholder="Search path, algorithm or code" value={q} onChange={(e) => setQ(e.target.value)} />
          <span className="grow" style={{ flex: 1 }} />
          <a className="btn ghost sm" href={exportBase + "csv"} download>Export CSV</a>
          <a className="btn ghost sm" href={exportBase + "sarif"} download>Export SARIF</a>
        </div>
        <div className="tw"><table>
          <thead><tr><th>Severity</th><th>Algorithm</th><th>Layer</th><th>Owner</th><th>Location</th><th>Replace with</th>{advanced && <th>OID</th>}</tr></thead>
          <tbody>
            {rows.slice(0, limit).map((f, i) => (
              <tr key={i} tabIndex={0} onClick={(e) => openRow(e, f)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openRow(e, f); } }} aria-label={`${f.algorithm} in ${f.location}`}>
                <td><span className="sev" style={{ color: HEX[f.severity] }}>{LABEL[f.severity]}</span>{f.tier0 && <span className="t0">Tier-0</span>}</td>
                <td><b>{f.algorithm}</b><div className="muted small">{f.quantum_status}{f.hndl ? ", exposed to harvest-now-decrypt-later" : ""}</div></td>
                <td>{f.layer}</td><td>{f.owner || "–"}</td>
                <td className="mono" style={{ wordBreak: "break-all", maxWidth: 360 }}>{f.location}{f.line ? `:${f.line}` : ""}</td>
                <td>{f.pqc_target || "–"}</td>{advanced && <td className="mono">{f.oid || "–"}</td>}
              </tr>))}
            {!rows.length && <tr><td colSpan={advanced ? 7 : 6} className="empty">No findings match these filters.</td></tr>}
          </tbody>
        </table></div>
        {rows.length > limit && <p style={{ marginTop: 12 }} className="muted">Showing {limit} of {rows.length}. <button className="btn ghost sm" onClick={() => setLimit(limit + 300)}>Show 300 more</button></p>}
      </section>

      {result.libraries.length > 0 && <section className="panel"><header><h2>Cryptographic libraries</h2></header>
        <div className="chips" style={{ marginTop: 0 }}>{result.libraries.map((l, i) => <span key={i} className="chip" style={{ paddingRight: 12 }} title={`${l.manifest}${l.note ? " - " + l.note : ""}`}>{l.name}{l.version ? ` ${l.version}` : ""}{l.pqc ? " (post-quantum)" : ""}{l.note && !l.pqc ? `: ${l.note}` : ""}</span>)}</div></section>}
      <Drawer f={pick} onClose={() => { setPick(null); setTimeout(() => opener.current?.focus(), 0); }} />
    </div>
  );
}
