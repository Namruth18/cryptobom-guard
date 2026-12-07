import React, { useMemo } from "react";
import { HEX, SEVS, rng, reducedMotion, useCountUp } from "../utils.js";

/* The seal: banknote-style guilloche rosettes. The pattern is intact for a high readiness score and fractures
   (gaps, red crack lines) as the score falls. The outer edge is a ring split by finding severity. */
const POLES = [[7, 0.62], [9, 0.78], [11, 0.9], [8, 0.7], [13, 0.84], [10, 0.56]];

function rosette(p, d, target, rand, damage) {
  const pts = [];
  const N = 900, scale = target / (p - 1 + (p - 1) * d);
  for (let i = 0; i <= N; i++) {
    const t = (i / N) * Math.PI * 2;
    pts.push([(p - 1) * Math.cos(t) * scale + (p - 1) * d * Math.cos((p - 1) * t) * scale, (p - 1) * Math.sin(t) * scale - (p - 1) * d * Math.sin((p - 1) * t) * scale]);
  }
  let out = "", pen = false, gap = 0;
  for (const [x, y] of pts) {
    if (gap > 0) { gap--; pen = false; continue; }
    if (damage > 0 && rand() < damage * 0.012) { gap = 6 + Math.floor(rand() * 46 * (0.4 + damage)); pen = false; continue; }
    out += (pen ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
    pen = true;
  }
  return out;
}

function arc(cx, cy, r, a0, a1) {
  const p = (a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
  const [x0, y0] = p(a0), [x1, y1] = p(a1);
  return `M${x0.toFixed(2)} ${y0.toFixed(2)}A${r} ${r} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
}

export default function Seal({ score, counts, seed = "seal", size = 360, scanning = false, idle = false }) {
  const c = size / 2, damage = scanning || score == null ? 0 : Math.max(0, (100 - score) / 100);
  const still = reducedMotion();
  const { paths, cracks, ring } = useMemo(() => {
    const rand = rng(seed + ":" + Math.round(damage * 20));
    const paths = POLES.map(([p, d], i) => rosette(p, d, c * (0.74 - i * 0.02), rand, damage * (i % 2 ? 0.8 : 1)));
    const total = counts ? SEVS.reduce((n, s) => n + (counts[s] || 0), 0) : 0;
    const ring = []; let a = -Math.PI / 2;
    if (total) for (const s of ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]) {
      const share = (counts[s] || 0) / total; if (!share) continue;
      ring.push({ s, d: arc(c, c, c * 0.93, a + 0.004, a + share * Math.PI * 2 - 0.004) }); a += share * Math.PI * 2;
    }
    const cracks = [];
    if (counts && total && damage > 0.15) {
      const n = Math.min(14, Math.round((counts.CRITICAL / total) * 40) + Math.round(damage * 4));
      for (let i = 0; i < n; i++) {
        const ang = rand() * Math.PI * 2, r0 = c * (0.3 + rand() * 0.35), len = c * (0.12 + rand() * 0.25);
        let x = c + Math.cos(ang) * r0, y = c + Math.sin(ang) * r0, d = `M${x.toFixed(1)} ${y.toFixed(1)}`;
        for (let k = 0; k < 4; k++) { x += Math.cos(ang + (rand() - 0.5) * 1.1) * len / 4; y += Math.sin(ang + (rand() - 0.5) * 1.1) * len / 4; d += `L${x.toFixed(1)} ${y.toFixed(1)}`; }
        cracks.push(d);
      }
    }
    return { paths, cracks, ring };
  }, [seed, size, damage, counts, c]);
  const shown = useCountUp(score, 1100);
  const label = idle ? "CryptoBOM-Guard seal" : scanning ? "Reading your cryptography" : score == null ? "No cryptography found" : `Quantum readiness ${score} out of 100`;

  return (
    <div className={"seal" + (scanning ? " is-scanning" : "")} style={{ width: size }} role="img" aria-label={label}>
      <svg viewBox={`0 0 ${size} ${size}`}>
        <circle cx={c} cy={c} r={c * 0.985} fill="none" stroke="rgba(231,238,232,.14)" />
        <circle cx={c} cy={c} r={c * 0.9} fill="none" stroke="rgba(231,238,232,.14)" strokeDasharray="1 5" />
        <g transform={`translate(${c} ${c})`}><g className="seal-curves">
          {paths.map((d, i) => (
            <path key={i} d={d} fill="none" pathLength="1" className={still ? "" : "seal-draw"} style={{ animationDelay: `${i * 140}ms` }}
              stroke={i % 3 === 0 ? "rgba(231,238,232,.9)" : "rgba(168,214,196,.7)"} strokeWidth={i % 3 === 0 ? 0.9 : 0.6} />
          ))}
        </g></g>
        {ring.map((r) => <path key={r.s} d={r.d} fill="none" stroke={HEX[r.s]} strokeWidth="9" strokeLinecap="butt" />)}
        {!ring.length && !scanning && <circle cx={c} cy={c} r={c * 0.93} fill="none" stroke="rgba(231,238,232,.3)" strokeWidth="2" />}
        {cracks.map((d, i) => <path key={i} d={d} fill="none" stroke="#ff6a5f" strokeWidth="1.6" strokeLinecap="round" opacity=".9" />)}
        <circle cx={c} cy={c} r={c * 0.25} fill="#0e2d31" stroke="rgba(231,238,232,.5)" />
      </svg>
      <div className="seal-core">
        {idle ? <span style={{ fontSize: ".95rem", color: "#cfe3da" }}>ready</span> : scanning ? <span className="seal-dots" aria-hidden="true"><i /><i /><i /></span> : <>
          <b>{score == null ? "–" : Math.round(shown)}</b><span>{score == null ? "nothing found" : "of 100"}</span></>}
      </div>
    </div>
  );
}
