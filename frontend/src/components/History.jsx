import React, { useEffect, useState } from "react";
import { getJSON, del } from "../api.js";

function Chart({ points }) {
  const W = 900, H = 240, P = 36;
  if (points.length < 2) return <div className="empty" style={{ padding: 28 }}>Scan this project at least twice to draw its progress.</div>;
  const x = (i) => P + (i * (W - 2 * P)) / (points.length - 1), y = (v) => H - P - (v / 100) * (H - 2 * P);
  const pts = points.map((p, i) => [x(i), y(p.score ?? 0), p]);
  const line = pts.map((p) => `${p[0]},${p[1]}`).join(" ");
  return (
    <svg className="chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Quantum readiness score over time">
      <defs><linearGradient id="area" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor="#1f8a64" stopOpacity=".35" /><stop offset="1" stopColor="#1f8a64" stopOpacity="0" /></linearGradient></defs>
      {[0, 25, 50, 75, 100].map((g) => <g key={g}><line x1={P} x2={W - P} y1={y(g)} y2={y(g)} stroke="#d3dfd8" /><text x={6} y={y(g) + 4} fontSize="11" fill="#44616a">{g}</text></g>)}
      <polygon points={`${x(0)},${y(0)} ${line} ${x(points.length - 1)},${y(0)}`} fill="url(#area)" />
      <polyline fill="none" stroke="#0e2d31" strokeWidth="2.5" strokeLinejoin="round" points={line} />
      {pts.map(([cx, cy, p]) => <g key={p.id}><circle cx={cx} cy={cy} r="5.5" fill="#f6f9f4" stroke="#0e2d31" strokeWidth="2.5" /><title>{`${p.created.slice(0, 16).replace("T", " ")}: score ${p.score}, ${p.critical} critical`}</title>
        <text x={cx} y={H - 12} fontSize="10.5" textAnchor="middle" fill="#44616a">{p.created.slice(5, 10)}</text></g>)}
    </svg>
  );
}

export default function History({ current, onOpen }) {
  const [targets, setTargets] = useState([]), [target, setTarget] = useState(""), [scans, setScans] = useState([]);
  const [a, setA] = useState(""), [b, setB] = useState(""), [cmp, setCmp] = useState(null), [err, setErr] = useState("");
  const loadTargets = () => getJSON("/api/history/targets").then((t) => { setTargets(t); setTarget((cur) => cur || (current?.target && t.some((x) => x.target === current.target) ? current.target : t[0]?.target || "")); }).catch((e) => setErr(e.message));
  useEffect(() => { loadTargets(); }, [current?.scan_id]);
  useEffect(() => { if (!target) return; getJSON("/api/history?target=" + encodeURIComponent(target)).then((s) => { setScans(s); setCmp(null); setA(s.length > 1 ? s[0].id : ""); setB(s.length ? s[s.length - 1].id : ""); }).catch((e) => setErr(e.message)); }, [target, current?.scan_id]);
  const compare = () => getJSON(`/api/compare?a=${a}&b=${b}`).then(setCmp).catch((e) => setErr(e.message));
  const open = (id) => getJSON("/api/scan/" + id).then(onOpen).catch((e) => setErr(e.message));
  const remove = async (id) => { if (!window.confirm("Delete this saved scan?")) return; await del("/api/history/" + id); setScans(scans.filter((s) => s.id !== id)); loadTargets(); };
  const first = scans[0], last = scans[scans.length - 1];
  if (!targets.length) return <div className="wrap"><div className="panel empty">{err ? <div className="err">{err}</div> : <><h2>No saved scans yet</h2><p className="muted" style={{ marginTop: 8 }}>Every scan is saved automatically. Scan the same project name again later to see your progress here.</p></>}</div></div>;
  const when = (s) => s.created.slice(0, 16).replace("T", " ");
  return (
    <div className="wrap">
      {err && <div className="err" role="alert">{err}</div>}
      <section className="panel"><header><h2>Progress</h2><p>Scans are saved in a local database and grouped by project name.</p></header>
        <div className="row" style={{ marginBottom: 14 }}><label htmlFor="tg" style={{ fontWeight: 650 }}>Project</label>
          <select id="tg" style={{ width: "auto" }} value={target} onChange={(e) => setTarget(e.target.value)}>{targets.map((t) => <option key={t.target} value={t.target}>{t.target} ({t.n} scans)</option>)}</select>
          {first && last && first.id !== last.id && <span>Score <b>{first.score}</b> to <b className={last.score >= first.score ? "up" : "down"}>{last.score}</b>. Critical <b>{first.critical}</b> to <b>{last.critical}</b>.</span>}</div>
        <Chart points={scans} /></section>
      <section className="panel"><header><h2>Saved scans</h2></header>
        <div className="tw"><table><thead><tr><th>When</th><th>Score</th><th>Critical</th><th>High</th><th>Medium</th><th>Assets</th><th /></tr></thead>
          <tbody>{[...scans].reverse().map((s) => <tr key={s.id} style={{ cursor: "default" }}><td>{when(s)} <span className="tag mono">{s.id}</span></td><td><b>{s.score ?? "–"}</b></td><td>{s.critical}</td><td>{s.high}</td><td>{s.medium}</td><td>{s.assets}</td>
            <td style={{ whiteSpace: "nowrap" }}><button className="btn ghost sm" onClick={() => open(s.id)}>Open</button> <button className="btn ghost sm" onClick={() => remove(s.id)}>Delete</button></td></tr>)}</tbody></table></div></section>
      <section className="panel"><header><h2>Compare two scans</h2><p>See which risky assets were fixed and which are new.</p></header>
        <div className="row"><label htmlFor="ca">Older</label><select id="ca" style={{ width: "auto" }} value={a} onChange={(e) => setA(e.target.value)}>{scans.map((s) => <option key={s.id} value={s.id}>{when(s)}</option>)}</select>
          <label htmlFor="cb">Newer</label><select id="cb" style={{ width: "auto" }} value={b} onChange={(e) => setB(e.target.value)}>{scans.map((s) => <option key={s.id} value={s.id}>{when(s)}</option>)}</select>
          <button className="btn" disabled={!a || !b || a === b} onClick={compare}>Compare</button></div>
        {cmp && <div style={{ marginTop: 16 }}>
          <p>Score change <b className={cmp.score_delta >= 0 ? "up" : "down"}>{cmp.score_delta > 0 ? "+" : ""}{cmp.score_delta ?? "n/a"}</b>. <b className="up">{cmp.fixed_count} risky assets fixed</b>, <b className={cmp.new_count ? "down" : ""}>{cmp.new_count} new risky assets</b>, {cmp.persisting} unchanged.</p>
          <div className="diffgrid" style={{ marginTop: 12 }}>{[["Fixed", cmp.fixed], ["New", cmp.new]].map(([t, rows]) => <div key={t}><h3 style={{ marginBottom: 8 }}>{t}</h3><div className="tw" style={{ maxHeight: 280, overflow: "auto" }}><table><tbody>{rows.map((r, i) => <tr key={i} style={{ cursor: "default" }}><td>{r.severity}</td><td>{r.algorithm}</td><td className="mono">{r.location}</td></tr>)}{!rows.length && <tr><td className="empty">None</td></tr>}</tbody></table></div></div>)}</div></div>}
      </section>
    </div>
  );
}
