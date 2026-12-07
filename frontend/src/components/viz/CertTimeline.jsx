import React from "react";
import { trunc } from "../../utils.js";

export default function CertTimeline({ certs }) {
  return (
    <div>
      {certs.slice(0, 14).map((c, i) => {
        const weak = (c.key_size && c.key_size < 2048) || ["md5", "sha1"].includes(c.signature_hash);
        const color = c.expired ? "var(--crit)" : c.days_left < 30 ? "var(--med)" : "var(--safe)";
        const pct = c.expired ? 100 : Math.min(100, Math.max(3, (c.days_left / 365) * 100));
        return (
          <div className="cert" key={i}>
            <div><b title={c.subject}>{trunc(c.subject.replace(/^CN=/, ""), 38)}</b><div className="muted small">{c.key_algorithm}{c.key_size ? `-${c.key_size}` : ""}{c.curve ? ` ${c.curve}` : ""}, {c.signature_algorithm}{weak && <span className="t0" style={{ marginLeft: 6 }}>weak</span>}</div></div>
            <div className="track" role="img" aria-label={c.expired ? "expired" : `${c.days_left} days left`}><i style={{ width: pct + "%", background: color }} /></div>
            <div className="small" style={{ color: c.expired ? "var(--crit)" : undefined, whiteSpace: "nowrap" }}>{c.expired ? "expired" : `${c.days_left} days`}</div>
          </div>
        );
      })}
      {certs.length > 14 && <p className="muted small" style={{ marginTop: 8 }}>{certs.length - 14} more certificates are in the CBOM.</p>}
    </div>
  );
}
