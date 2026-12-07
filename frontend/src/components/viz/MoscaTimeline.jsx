import React from "react";
import { useNarrow } from "../../utils.js";

/* Mosca's inequality drawn as a timeline: if (years data must stay secret + years to migrate) > years until a quantum
   computer exists, data captured today can be read before it stops being sensitive. */
export default function MoscaTimeline({ retention, migration, crqc }) {
  const narrow = useNarrow(640);
  const total = retention + migration;
  const max = Math.max(15, Math.ceil((Math.max(total, crqc) + 2) / 5) * 5);
  const W = narrow ? 340 : 560, L = 14, span = W - 2 * L, x = (y) => L + (y / max) * span;
  const exposed = Math.max(0, total - crqc);
  const ticks = []; for (let y = 0; y <= max; y += 5) ticks.push(y);
  return (
    <svg className="viz mosca" viewBox={`0 0 ${W} 124`} role="img"
      aria-label={exposed ? `Data stays sensitive ${exposed} years after a quantum computer could read it` : `Your migration finishes ${crqc - total} years before a quantum computer`}>
      <defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="#c1272d" /><rect width="2.5" height="6" fill="#ff8d84" /></pattern></defs>
      <rect x={x(0)} y="34" width={Math.max(0, x(migration) - x(0))} height="30" fill="#6e9ff0" />
      <rect x={x(migration)} y="34" width={Math.max(0, x(total) - x(migration))} height="30" fill="#c9a43a" />
      {exposed > 0 && <rect x={x(crqc)} y="34" width={x(total) - x(crqc)} height="30" fill="url(#hatch)" />}
      <text className="on-bar" x={x(0) + 6} y="53">Migrate: {migration}y</text>
      {retention >= (narrow ? 6 : 3) && <text className="on-bar" x={x(migration) + 6} y="53">{narrow ? `Secret: ${retention}y` : `Data stays secret: ${retention}y`}</text>}
      <line x1={x(crqc)} x2={x(crqc)} y1="14" y2="82" stroke="#ff8d84" strokeWidth="2" strokeDasharray="5 4" />
      <text x={Math.min(x(crqc) + 6, W - (narrow ? 130 : 150))} y="22" fill="#ffb3ac" fontWeight="650">Quantum computer in ~{crqc}y</text>
      <line x1={x(0)} x2={x(max)} y1="82" y2="82" stroke="#8fb5a8" />
      {ticks.map((t) => <g key={t}><line x1={x(t)} x2={x(t)} y1="82" y2="87" stroke="#8fb5a8" /><text x={x(t)} y="101" textAnchor="middle">{t}y</text></g>)}
      <text x={x(max / 2)} y="118" textAnchor="middle" fill="#9fc4b8">years from today</text>
    </svg>
  );
}
