import React, { useEffect, useRef, useState } from "react";
import { postForm, postJSON, getJSON } from "../api.js";
import Seal from "./Seal.jsx";
import SystemStatus from "./SystemStatus.jsx";

export default function Launchpad({ onResult, advanced, setAdvanced }) {
  const [kind, setKind] = useState("files");                 // simple mode: files | repo | site | code
  const [files, setFiles] = useState([]); const [over, setOver] = useState(false);
  const [code, setCode] = useState(""); const [filename, setFilename] = useState("snippet.py");
  const [hosts, setHosts] = useState(""); const [repo, setRepo] = useState("");
  const [project, setProject] = useState(""); const [owner, setOwner] = useState(""); const [rules, setRules] = useState(""); const [tier0, setTier0] = useState("");
  const [ret, setRet] = useState(10); const [mig, setMig] = useState(5); const [crqc, setCrqc] = useState(10);
  const [deps, setDeps] = useState(false); const [ignore, setIgnore] = useState(""); const [maxMb, setMaxMb] = useState("");
  const [k8s, setK8s] = useState(false); const [kctx, setKctx] = useState(""); const [kns, setKns] = useState(""); const [khosts, setKhosts] = useState(true); const [kimg, setKimg] = useState(false);
  const [ifaces, setIfaces] = useState(null); const [iface, setIface] = useState(""); const [secs, setSecs] = useState(20);
  const [busy, setBusy] = useState(false); const [elapsed, setElapsed] = useState(0); const [error, setError] = useState("");
  const input = useRef();

  useEffect(() => { if (!busy) return; setElapsed(0); const t = setInterval(() => setElapsed((e) => e + 1), 1000); return () => clearInterval(t); }, [busy]);
  const addFiles = (l) => setFiles((f) => [...f, ...Array.from(l)]);
  const show = (k) => advanced || kind === k;
  const name = () => project.trim() || (repo ? repo.split("/").pop() : files[0]?.name?.replace(/\.[^.]+$/, "") || hosts.split(/[,\s]+/)[0] || (k8s ? "k8s-cluster" : "scan-target"));
  const ready = (show("files") && files.length) || (show("code") && code.trim()) || (show("site") && hosts.trim()) || (show("repo") && repo.trim()) || (advanced && k8s);

  async function run() {
    setError(""); setBusy(true);
    try {
      const fd = new FormData();
      if (show("files")) files.forEach((f) => fd.append("files", f, f.name));
      fd.append("code", show("code") ? code : ""); fd.append("filename", filename); fd.append("hosts", show("site") ? hosts : ""); fd.append("repo_url", show("repo") ? repo : "");
      Object.entries({ owner, tier0, ownership_rules: rules, retention_years: ret, migration_years: mig, crqc_years: crqc, include_deps: deps, ignore_globs: ignore,
        k8s: advanced && k8s, k8s_context: kctx, k8s_namespace: kns, k8s_hosts: khosts, k8s_images: kimg, target_name: name() }).forEach(([k, v]) => fd.append(k, v));
      if (maxMb) fd.append("max_file_mb", maxMb);
      onResult(await postForm("/api/scan", fd));
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  }
  async function listIfaces() { setError(""); try { const l = await getJSON("/api/capture/interfaces"); setIfaces(l); if (l[0]) setIface(l[0].name); } catch (e) { setError(e.message); } }
  async function capture() {
    setError(""); setBusy(true);
    try { onResult(await postJSON("/api/scan/capture", { interface: iface || null, seconds: secs, owner, target_name: project.trim() || "passive-capture" })); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  }

  if (busy) return (
    <div className="wrap"><section className="panel dark scanning" aria-live="polite">
      <Seal scanning size={300} />
      <div><h2 style={{ fontSize: "1.6rem" }}>Reading your cryptography</h2>
        <p style={{ color: "#b9d3c9", marginTop: 6 }}>Large repositories and images can take a minute or two.</p></div>
      <div className="timer" style={{ color: "#9fc4b8" }}>{elapsed}s elapsed</div>
    </section></div>
  );

  const files_ui = (
    <div>
      <div className={"drop" + (over ? " over" : "")} role="button" tabIndex={0} aria-label="Choose files to scan"
        onClick={() => input.current.click()} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current.click()}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); addFiles(e.dataTransfer.files); }}>
        <b>Drop files or a project zip here</b>
        Source code, configs, certificates, programs (.exe .so .class), Docker image tars, and packet captures (.pcap)
        <input ref={input} id="file-input" type="file" multiple hidden onChange={(e) => { addFiles(e.target.files); e.target.value = ""; }} />
      </div>
      {files.length > 0 && <div className="chips">{files.map((f, i) => <span className="chip" key={i}>{f.name}<button aria-label={`Remove ${f.name}`} onClick={() => setFiles(files.filter((_, j) => j !== i))}>×</button></span>)}</div>}
    </div>
  );
  const repo_ui = (<div><label className="f" htmlFor="repo" style={{ marginTop: 0 }}>Public git repository <small>(https link)</small></label><input id="repo" type="text" placeholder="https://github.com/your-org/your-service" value={repo} onChange={(e) => setRepo(e.target.value)} /></div>);
  const site_ui = (<div><label className="f" htmlFor="hosts" style={{ marginTop: 0 }}>Websites or servers <small>(one per line, optional :port)</small></label>
    <textarea id="hosts" style={{ minHeight: 84 }} placeholder={"payments.yourcompany.com\napi.yourcompany.com:8443"} value={hosts} onChange={(e) => setHosts(e.target.value)} />
    <p className="muted small" style={{ marginTop: 6 }}>We open a real TLS connection and test which protocol versions and ciphers the server accepts. Only test systems you are allowed to test.</p></div>);
  const code_ui = (<div><label className="f" htmlFor="fn" style={{ marginTop: 0 }}>File name <small>(its ending sets the language)</small></label><input id="fn" type="text" value={filename} onChange={(e) => setFilename(e.target.value)} />
    <textarea aria-label="Code to scan" style={{ marginTop: 8 }} placeholder="Paste a few lines of code" value={code} onChange={(e) => setCode(e.target.value)} /></div>);

  return (
    <div className="wrap">
      <section className="panel compose">
        {!advanced && <div className="compose-art" aria-hidden="true"><Seal idle size={236} seed="idle" /></div>}
        <h1>{advanced ? "Scan everything in one pass" : "Find the cryptography quantum computers will break"}</h1>
        <p className="lead">{advanced ? "Combine files, repositories, live servers, clusters and packet captures. Every source goes into one inventory, one score and one CBOM." : "Add your code, a repository or a website. We list every algorithm we find, rate its risk, and tell you what to replace it with."}</p>
        {!advanced && <div className="seg" role="group" aria-label="What to scan" style={{ marginBottom: 18 }}>
          {[["files", "Files"], ["repo", "Repository"], ["site", "Website"], ["code", "Paste code"]].map(([k, l]) => <button key={k} aria-pressed={kind === k} onClick={() => setKind(k)}>{l}</button>)}</div>}
        <div className={advanced ? "grid g2" : ""}>
          {show("files") && files_ui}{show("repo") && repo_ui}{show("site") && site_ui}{show("code") && code_ui}
        </div>
        <label className="f" htmlFor="project">Project name <small>(scans with the same name are tracked together on the History tab)</small></label>
        <input id="project" type="text" placeholder="payments-service" value={project} onChange={(e) => setProject(e.target.value)} style={{ maxWidth: 420 }} />
        {error && <div className="err" role="alert" style={{ marginTop: 16 }}>{error}</div>}
        <div className="row" style={{ marginTop: 22 }}>
          <button className="btn big" disabled={!ready} onClick={run}>Scan now</button>
          {!advanced && <span className="muted small">Need Kubernetes, packet capture or ownership rules? <button className="btn ghost sm" onClick={() => setAdvanced(true)}>Switch to Advanced</button></span>}
        </div>
      </section>

      {advanced && <section className="panel">
        <header><h2>Advanced options</h2><p>Everything here is optional. Defaults give a good result.</p></header>
        <details className="acc" open><summary>Owners and risk model</summary><div>
          <div className="grid g2"><div>
            <label className="f" htmlFor="own">Default owner <small>(team or service)</small></label><input id="own" type="text" value={owner} onChange={(e) => setOwner(e.target.value)} />
            <label className="f" htmlFor="rules">Ownership rules <small>one per line: pattern = owner. A CODEOWNERS file in the repository is used automatically.</small></label>
            <textarea id="rules" style={{ minHeight: 84 }} placeholder={"payments/ = Payments Team\n*.bank.com = Network Ops"} value={rules} onChange={(e) => setRules(e.target.value)} />
            <label className="f" htmlFor="t0">Tier-0 patterns <small>words in a path or host that mark critical assets</small></label><input id="t0" type="text" placeholder="payment, auth, vault" value={tier0} onChange={(e) => setTier0(e.target.value)} /></div>
            <div><label className="f" htmlFor="r1">Years the data must stay secret</label><input id="r1" type="number" min="0" value={ret} onChange={(e) => setRet(+e.target.value)} />
              <label className="f" htmlFor="r2">Years your migration will take</label><input id="r2" type="number" min="0" value={mig} onChange={(e) => setMig(+e.target.value)} />
              <label className="f" htmlFor="r3">Years until a quantum computer can break today's keys</label><input id="r3" type="number" min="1" value={crqc} onChange={(e) => setCrqc(+e.target.value)} /></div></div>
        </div></details>
        <details className="acc"><summary>Scan limits</summary><div>
          <label className="check"><input type="checkbox" checked={deps} onChange={(e) => setDeps(e.target.checked)} /><span>Include third-party dependency folders (node_modules, vendor). Off by default because other people's libraries add findings you cannot fix.</span></label>
          <div className="grid g2"><div><label className="f" htmlFor="ign">Ignore patterns <small>one per line, e.g. tests/ or *.generated.py</small></label><textarea id="ign" style={{ minHeight: 70 }} value={ignore} onChange={(e) => setIgnore(e.target.value)} /></div>
            <div><label className="f" htmlFor="mb">Skip files larger than <small>MB (default 128)</small></label><input id="mb" type="number" min="1" value={maxMb} onChange={(e) => setMaxMb(e.target.value)} /></div></div>
        </div></details>
        <details className="acc"><summary>Kubernetes cluster</summary><div>
          <label className="check"><input type="checkbox" checked={k8s} onChange={(e) => setK8s(e.target.checked)} /><span>Scan the cluster you are connected to with kubectl. Read-only: Ingress TLS policy, TLS secrets (certificates only, private keys are never read), TLS settings in ConfigMaps, and the list of images.</span></label>
          {k8s && <div className="grid g2"><div><label className="f" htmlFor="kc">kubectl context <small>blank = current</small></label><input id="kc" type="text" value={kctx} onChange={(e) => setKctx(e.target.value)} />
            <label className="f" htmlFor="kn">Namespace <small>blank = all</small></label><input id="kn" type="text" value={kns} onChange={(e) => setKns(e.target.value)} /></div>
            <div><label className="check"><input type="checkbox" checked={khosts} onChange={(e) => setKhosts(e.target.checked)} /><span>Also test the Ingress hosts with live TLS handshakes</span></label>
              <label className="check"><input type="checkbox" checked={kimg} onChange={(e) => setKimg(e.target.checked)} /><span>Pull and deep-scan up to 10 images (needs Docker, can be slow)</span></label></div></div>}
        </div></details>
        <details className="acc"><summary>Passive capture of live traffic</summary><div>
          <p className="muted small" style={{ margin: "4px 0 12px" }}>Listens to TLS handshakes on this computer and reports the exact cipher suite, version and key exchange, including hybrid post-quantum groups. Needs Npcap (Windows) or libpcap, and administrator rights. To analyse a recorded capture instead, drop a .pcap file in the Files box.</p>
          <div className="row"><button className="btn ghost sm" onClick={listIfaces}>List network interfaces</button>
            {ifaces && <select aria-label="Network interface" style={{ width: "auto", maxWidth: 380 }} value={iface} onChange={(e) => setIface(e.target.value)}>{ifaces.map((i) => <option key={i.name} value={i.name}>{i.description}</option>)}</select>}
            <label htmlFor="secs">Seconds</label><input id="secs" type="number" min="1" max="300" style={{ width: 90 }} value={secs} onChange={(e) => setSecs(+e.target.value)} />
            <button className="btn" onClick={capture}>Capture and analyse</button></div>
        </div></details>
        <details className="acc"><summary>What works on this computer</summary><div><SystemStatus /></div></details>
      </section>}
    </div>
  );
}
