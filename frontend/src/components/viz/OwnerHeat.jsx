import React from "react";

const shade = (rgb, v, max) => ({ background: v ? `rgba(${rgb},${0.15 + 0.75 * (v / max)})` : undefined, color: v && v / max > 0.55 ? "#fff" : undefined });
export default function OwnerHeat({ owners, onPick, active }) {
  const max = Math.max(1, ...owners.flatMap((o) => [o.CRITICAL, o.HIGH, o.MEDIUM]));
  return (
    <div className="heat" role="table" aria-label="Findings by owner and severity">
      <div className="hr" role="row"><span className="hn muted small">Owner</span><span className="hc" role="columnheader">Critical</span><span className="hc" role="columnheader">High</span><span className="hc" role="columnheader">Medium</span><span className="hc" role="columnheader">All</span></div>
      {owners.slice(0, 12).map((o) => (
        <div className="hr" role="row" key={o.owner}>
          <button className="hn" onClick={() => onPick(active === o.owner ? "ALL" : o.owner)} aria-pressed={active === o.owner} title={`Show only ${o.owner}`}>{o.owner}</button>
          <span className="hc" style={shade("193,39,45", o.CRITICAL, max)} role="cell">{o.CRITICAL}</span>
          <span className="hc" style={shade("214,116,42", o.HIGH, max)} role="cell">{o.HIGH}</span>
          <span className="hc" style={shade("184,144,31", o.MEDIUM, max)} role="cell">{o.MEDIUM}</span>
          <span className="hc" role="cell">{o.total}</span>
        </div>
      ))}
    </div>
  );
}
