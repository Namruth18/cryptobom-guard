import React, { useEffect, useRef } from "react";
import { HEX, LABEL } from "../utils.js";

export default function Drawer({ f, onClose }) {
  const btn = useRef();
  useEffect(() => { btn.current?.focus(); const k = (e) => e.key === "Escape" && onClose(); window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k); }, [onClose]);
  if (!f) return null;
  const rows = [
    ["Where", `${f.location}${f.line ? `:${f.line}` : ""}`], ["Layer", f.layer], ["Owner", f.owner || "unassigned"],
    ["Quantum status", f.quantum_status], ["Purpose", f.purpose], ["Harvest now, decrypt later", f.hndl ? "Yes: exposed" : "No"],
    ["Classical strength", f.classical_bits ? `${f.classical_bits} bits` : "n/a"], ["NIST quantum level", f.nist_quantum_level ?? "n/a"],
    ["OID", f.oid || "n/a"], ["Replace with", f.pqc_target || "No change needed"],
    ...(f.meta?.offset != null ? [["Binary offset", `0x${f.meta.offset.toString(16)}`]] : []), ...(f.meta?.group ? [["Key exchange group", f.meta.group]] : []),
    ...(f.tier0 ? [["Tier-0", "Yes: this is a critical asset"]] : []),
  ];
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={`Details for ${f.algorithm}`}>
        <div className="row" style={{ justifyContent: "space-between" }}>
          <span className="sev" style={{ color: HEX[f.severity] }}>{LABEL[f.severity]}</span>
          <button ref={btn} className="btn ghost sm" onClick={onClose}>Close</button>
        </div>
        <h2 style={{ marginTop: 10, fontSize: "1.8rem" }}>{f.algorithm}</h2>
        <p className="muted" style={{ marginTop: 6 }}>{f.rationale}</p>
        <dl>{rows.map(([k, v]) => <React.Fragment key={k}><dt>{k}</dt><dd>{String(v)}</dd></React.Fragment>)}</dl>
        {f.evidence && <><h3 style={{ marginBottom: 8 }}>Evidence</h3><pre className="code">{f.evidence}</pre></>}
      </aside>
    </>
  );
}
