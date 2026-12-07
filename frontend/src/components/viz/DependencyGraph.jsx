import React, { useEffect, useRef } from "react";
import * as d3 from "d3";
import { HEX, RANK } from "../../utils.js";

const worst = (a, b) => (RANK[a] <= RANK[b] ? a : b);
export default function DependencyGraph({ findings }) {
  const ref = useRef();
  useEffect(() => {
    const svg = d3.select(ref.current); svg.selectAll("*").remove();
    const W = ref.current.clientWidth || 900, H = 480;
    const locs = new Map(), algs = new Map(), links = new Map();
    for (const f of findings) {
      const l = locs.get(f.location) || { id: "L:" + f.location, label: f.location, kind: "loc", sev: "SAFE", n: 0 };
      l.sev = worst(l.sev, f.severity); l.n++; locs.set(f.location, l);
      const a = algs.get(f.algorithm) || { id: "A:" + f.algorithm, label: f.algorithm, kind: "alg", sev: f.severity, n: 0 };
      a.n++; a.sev = worst(a.sev, f.severity); algs.set(f.algorithm, a);
      links.set(l.id + "|" + a.id, { source: l.id, target: a.id });
    }
    const keep = new Set([...locs.values()].sort((x, y) => RANK[x.sev] - RANK[y.sev] || y.n - x.n).slice(0, 30).map((l) => l.id));
    const ls = [...links.values()].filter((e) => keep.has(e.source));
    const usedAlg = new Set(ls.map((e) => e.target));
    const nodes = [...[...locs.values()].filter((l) => keep.has(l.id)), ...[...algs.values()].filter((a) => usedAlg.has(a.id))];
    if (!nodes.length) return;
    const sim = d3.forceSimulation(nodes).force("link", d3.forceLink(ls).id((d) => d.id).distance(95).strength(0.5))
      .force("charge", d3.forceManyBody().strength(-170)).force("x", d3.forceX(W / 2).strength(0.07)).force("y", d3.forceY(H / 2).strength(0.14)).force("collide", d3.forceCollide(30));
    const g = svg.append("g");
    svg.call(d3.zoom().scaleExtent([0.4, 4]).on("zoom", (e) => g.attr("transform", e.transform)));
    const link = g.append("g").attr("stroke", "#9db4aa").attr("stroke-opacity", 0.7).selectAll("line").data(ls).join("line");
    const node = g.append("g").selectAll("g").data(nodes).join("g").style("cursor", "grab")
      .call(d3.drag().on("start", (e, d) => { if (!e.active) sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
        .on("drag", (e, d) => { d.fx = e.x; d.fy = e.y; }).on("end", (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; }));
    node.append("circle").attr("r", (d) => (d.kind === "alg" ? 13 + Math.min(12, Math.sqrt(d.n) * 1.4) : 6.5))
      .attr("fill", (d) => (d.kind === "alg" ? HEX[d.sev] : "#f6f9f4")).attr("stroke", (d) => HEX[d.sev]).attr("stroke-width", 2.5);
    node.append("title").text((d) => `${d.label}: ${d.n} finding${d.n > 1 ? "s" : ""}`);
    const rad = (d) => (d.kind === "alg" ? 13 + Math.min(12, Math.sqrt(d.n) * 1.4) : 6.5);
    node.append("text").text((d) => (d.kind === "alg" ? d.label : d.label.split(/[/!]/).pop().slice(0, 26)))
      .attr("dy", (d) => (d.kind === "alg" ? rad(d) + 13 : -11)).attr("text-anchor", "middle").attr("font-size", 11)
      .attr("font-weight", (d) => (d.kind === "alg" ? 700 : 500)).attr("fill", "#0e2d31").attr("stroke", "#eef4ef").attr("stroke-width", 3).attr("paint-order", "stroke").style("pointer-events", "none");
    sim.on("tick", () => {
      link.attr("x1", (d) => d.source.x).attr("y1", (d) => d.source.y).attr("x2", (d) => d.target.x).attr("y2", (d) => d.target.y);
      for (const d of nodes) { d.x = Math.max(40, Math.min(W - 40, d.x)); d.y = Math.max(34, Math.min(H - 40, d.y)); }
      link.attr("x1", (d) => d.source.x).attr("y1", (d) => d.source.y).attr("x2", (d) => d.target.x).attr("y2", (d) => d.target.y);
      node.attr("transform", (d) => `translate(${d.x},${d.y})`);
    });
    return () => sim.stop();
  }, [findings]);
  return <svg ref={ref} className="graph" role="img" aria-label="Constellation of files and hosts linked to the algorithms they use" />;
}
