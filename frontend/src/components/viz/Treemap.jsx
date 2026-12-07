import React, { useEffect, useMemo, useRef, useState } from "react";
import * as d3 from "d3";
import { HEX, RANK } from "../../utils.js";

export default function Treemap({ findings, onPick, active }) {
  const ref = useRef(); const [w, setW] = useState(600); const H = 300;
  useEffect(() => { const ro = new ResizeObserver(([e]) => setW(Math.floor(e.contentRect.width))); ro.observe(ref.current); return () => ro.disconnect(); }, []);
  const tiles = useMemo(() => {
    const m = new Map();
    for (const f of findings) { const a = m.get(f.algorithm) || { name: f.algorithm, value: 0, sev: "SAFE" }; a.value++; if (RANK[f.severity] < RANK[a.sev]) a.sev = f.severity; m.set(f.algorithm, a); }
    const root = d3.hierarchy({ children: [...m.values()] }).sum((d) => d.value || 0).sort((a, b) => b.value - a.value);
    d3.treemap().size([w, H]).paddingInner(2).round(true)(root);
    return root.leaves();
  }, [findings, w]);
  return (
    <div className="tm" ref={ref} role="group" aria-label="Algorithms by number of findings">
      {tiles.map((t) => {
        const tw = t.x1 - t.x0, th = t.y1 - t.y0;
        return (
          <button key={t.data.name} onClick={() => onPick(active === t.data.name ? "" : t.data.name)} title={`${t.data.name}: ${t.data.value} findings, worst ${t.data.sev.toLowerCase()}`}
            aria-pressed={active === t.data.name}
            style={{ left: t.x0, top: t.y0, width: tw, height: th, background: HEX[t.data.sev], outline: active === t.data.name ? "3px solid #0e2d31" : "none", outlineOffset: -3 }}>
            {tw > 52 && th > 34 ? <>{t.data.name}<small>{t.data.value}</small></> : null}
          </button>
        );
      })}
    </div>
  );
}
