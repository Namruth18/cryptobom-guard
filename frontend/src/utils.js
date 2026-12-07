import { useEffect, useState } from "react";

export const SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"];
export const LABEL = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", SAFE: "Safe" };
export const HEX = { CRITICAL: "#c1272d", HIGH: "#d6742a", MEDIUM: "#b8901f", LOW: "#2f78a8", SAFE: "#1f8a64" };
export const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, SAFE: 4 };

export const reducedMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

// mulberry32: tiny seeded PRNG so a scan always draws the same seal
export function rng(seedStr) {
  let h = 1779033703 ^ seedStr.length;
  for (let i = 0; i < seedStr.length; i++) { h = Math.imul(h ^ seedStr.charCodeAt(i), 3432918353); h = (h << 13) | (h >>> 19); }
  let a = h >>> 0;
  return () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

export function useCountUp(target, ms = 900) {
  const [v, setV] = useState(reducedMotion() ? target : 0);
  useEffect(() => {
    if (target == null || reducedMotion()) { setV(target); return; }
    let raf, t0;
    const step = (t) => { t0 ??= t; const p = Math.min(1, (t - t0) / ms); setV(target * (1 - Math.pow(1 - p, 3))); if (p < 1) raf = requestAnimationFrame(step); };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target, ms]);
  return v;
}

export function useStored(key, initial) {
  const [v, setV] = useState(() => { try { return JSON.parse(localStorage.getItem(key)) ?? initial; } catch { return initial; } });
  useEffect(() => { try { localStorage.setItem(key, JSON.stringify(v)); } catch { /* storage unavailable */ } }, [key, v]);
  return [v, setV];
}

export const trunc = (s, n) => (s && s.length > n ? s.slice(0, n - 1) + "…" : s || "");
export const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;

export function useNarrow(px = 640) {
  const q = () => typeof matchMedia === "function" && matchMedia(`(max-width: ${px}px)`).matches;
  const [n, setN] = useState(q);
  useEffect(() => { const m = matchMedia(`(max-width: ${px}px)`); const f = () => setN(m.matches); m.addEventListener("change", f); return () => m.removeEventListener("change", f); }, [px]);
  return n;
}
