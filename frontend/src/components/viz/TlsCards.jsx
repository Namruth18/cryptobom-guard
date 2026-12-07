import React from "react";

const VERS = ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
function cls(v, state) {
  if (state === true) return v === "TLSv1.3" ? "on-ok" : v === "TLSv1.2" ? "on-warn" : "on-bad";
  return state == null ? "unk" : "";
}
export default function TlsCards({ tls }) {
  return (
    <div className="grid g3">
      {tls.map((t, i) => (
        <article className="tls" key={i}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <b className="mono" style={{ fontSize: ".9rem" }}>{t.location}</b>
            <span>{t.passive && <span className="tag">seen on the wire</span>} {t.trusted === true && <span className="tag">trusted certificate</span>}{t.trusted === false && <span className="tag" title={t.trust_error}>untrusted certificate</span>}</span>
          </div>
          {t.reachable ? <>
            <div className="ladder" aria-label="Protocol versions accepted">{VERS.map((v) => <span key={v} className={cls(v, t.versions?.[v])} title={t.versions?.[v] === true ? "accepted" : t.versions?.[v] == null ? "unknown" : "refused"}>{v.replace("v", " ")}</span>)}</div>
            <div className="small"><b>{t.negotiated.version}</b> <span className="mono">{t.negotiated.cipher}</span></div>
            <div className="small muted">Key exchange: {t.group || "not determined"}</div>
            <div className="row">
              <span className="tag" style={t.pq_hybrid === true ? { background: "#d3ecdf", color: "#10573d" } : t.pq_hybrid === false ? { background: "#f6dcd9", color: "#8f1b20" } : {}}>
                {t.pq_hybrid === true ? "Hybrid post-quantum key exchange" : t.pq_hybrid === false ? "Classical key exchange only" : "Hybrid status unknown (needs OpenSSL 3.5+)"}</span>
              {Object.keys(t.weak_ciphers || {}).filter((k) => t.weak_ciphers[k]).map((k) => <span key={k} className="t0">{k} {t.passive ? "offered by client" : "accepted"}</span>)}
            </div>
          </> : <div className="err">{t.error}</div>}
        </article>
      ))}
    </div>
  );
}
