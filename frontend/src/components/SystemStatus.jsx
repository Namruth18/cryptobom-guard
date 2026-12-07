import React, { useEffect, useState } from "react";
import { getJSON } from "../api.js";

export default function SystemStatus() {
  const [rows, setRows] = useState(null); const [err, setErr] = useState("");
  const load = () => { setErr(""); getJSON("/api/system").then(setRows).catch((e) => setErr(e.message)); };
  useEffect(load, []);
  if (err) return <div className="err">{err}</div>;
  if (!rows) return <p className="muted">Checking this machine…</p>;
  return (
    <>
      <div className="sys">
        {rows.map((r) => (
          <div key={r.id}><span className={"dot " + (r.ok ? "ok" : "bad")} aria-label={r.ok ? "ready" : "not ready"} /><b>{r.label}</b>
            <small>{r.ok || !r.needed_for ? r.detail : `${r.detail.replace(/\.?$/, ".")} Needed for: ${r.needed_for}.`}</small></div>
        ))}
      </div>
      <div style={{ marginTop: 12 }}><button className="btn ghost sm" onClick={load}>Check again</button></div>
    </>
  );
}
