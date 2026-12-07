import React, { useEffect, useState } from "react";
import { postJSON, getText } from "../api.js";
import { HEX, LABEL } from "../utils.js";

const Diff = ({ x }) => (
  <div style={{ marginBottom: 12 }}>
    <div className="diff"><div className="diffhead"><b className="mono">{x.location || x.path}:{x.line}</b><span className="muted">{x.rule}</span></div>
      {x.before ? <><div className="m">- {x.before}</div><div className="p">+ {x.after}</div></> : <div className="p">+ {x.rule}</div>}</div>
    {x.note && <p className="muted small" style={{ marginTop: 4 }}>Review: {x.note}</p>}
  </div>
);

export default function Remediation({ result }) {
  const [plan, setPlan] = useState(null), [cfg, setCfg] = useState("nginx"), [copied, setCopied] = useState(false);
  const [failOn, setFailOn] = useState("CRITICAL"), [gate, setGate] = useState(null), [yaml, setYaml] = useState("");
  const [provider, setProvider] = useState("github"), [glUrl, setGlUrl] = useState("https://gitlab.com"), [apply, setApply] = useState(true);
  const [repo, setRepo] = useState(""), [token, setToken] = useState(""), [base, setBase] = useState("");
  const [pr, setPr] = useState(null), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const id = result?.scan_id;

  useEffect(() => { if (!id) return; setErr(""); setPr(null); setPlan(null); postJSON("/api/remediate", { scan_id: id }).then(setPlan).catch((e) => setErr(e.message)); getText("/api/gate/workflow").then(setYaml).catch(() => {}); }, [id]);
  useEffect(() => { if (id) postJSON("/api/gate", { scan_id: id, fail_on: failOn.split(",") }).then(setGate).catch((e) => setErr(e.message)); }, [id, failOn]);
  if (!result) return <div className="wrap"><div className="panel empty"><h2>Nothing to fix yet</h2><p className="muted">Run a scan first. Fixes are generated from its findings.</p></div></div>;

  const copy = async () => { try { await navigator.clipboard.writeText(plan.configs[cfg]); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { setErr("Your browser blocked copying. Select the text and copy it manually."); } };
  const open = async () => {
    setBusy(true); setErr(""); setPr(null);
    try { setPr(await postJSON("/api/pr", { scan_id: id, repo: repo.trim(), token, base: base.trim() || null, provider, gitlab_url: glUrl.trim(), apply_fixes: apply })); setToken(""); }
    catch (e) { setErr(e.message); } finally { setBusy(false); }
  };
  const gl = provider === "gitlab";
  return (
    <div className="wrap">
      {err && <div className="err" role="alert">{err}</div>}
      <section className="panel">
        <header><h2>Automatic code fixes</h2><p>Safe, one-line rewrites: weak hashes become SHA-256, small RSA keys become 3072-bit, legacy TLS versions are removed or raised to 1.2. Nothing changes until you open a pull request with fixes ticked, and each file is checked against what was scanned first.</p></header>
        {plan?.auto_fixes?.length ? <div style={{ maxHeight: 420, overflow: "auto" }}>{plan.auto_fixes.slice(0, 40).map((x, i) => <Diff key={i} x={x} />)}{plan.auto_fixes.length > 40 && <p className="muted small">{plan.auto_fixes.length - 40} more are applied when the pull request is opened.</p>}</div>
          : <p className="muted">{plan ? "No lines in this scan can be fixed automatically. Use the list below for manual changes." : "Preparing fixes…"}</p>}
      </section>

      <section className="panel">
        <header><h2>Hybrid post-quantum TLS settings</h2><p>Turns on X25519MLKEM768 (X25519 combined with ML-KEM-768) and keeps classical groups so older clients still connect. Needs OpenSSL 3.5+ or Go 1.24+ on the server that ends TLS.{plan?.tls_hosts.length > 0 && <> Servers in this scan that need it: <b>{plan.tls_hosts.join(", ")}</b>.</>}</p></header>
        {plan && <>
          <div className="row" style={{ marginBottom: 10 }}><div className="seg" role="group" aria-label="Server type">{Object.keys(plan.configs).map((k) => <button key={k} aria-pressed={cfg === k} onClick={() => setCfg(k)}>{k}</button>)}</div>
            <button className="btn sm" onClick={copy}>{copied ? "Copied" : "Copy settings"}</button></div>
          <pre className="code">{plan.configs[cfg]}</pre></>}
      </section>

      <section className="panel">
        <header><h2>Build gate</h2><p>Runs on every pull request and fails the build only when the change itself adds the cryptography you choose below. Existing code is not blamed.</p></header>
        <div className="row" style={{ marginBottom: 12 }}>
          <label htmlFor="fo" style={{ fontWeight: 650 }}>Fail the build on</label>
          <select id="fo" style={{ width: "auto" }} value={failOn} onChange={(e) => setFailOn(e.target.value)}><option value="CRITICAL">Critical</option><option value="CRITICAL,HIGH">Critical and high</option><option value="CRITICAL,HIGH,MEDIUM">Critical, high and medium</option></select>
          {gate && <span className={"status-pill " + gate.status} role="status">{gate.status === "FAILED" ? "Would fail" : "Would pass"} (exit {gate.exit_code})</span>}
          {gate && <span className="muted small">{gate.violations.length} matching findings in this scan</span>}
        </div>
        {gate?.violations.length > 0 && <div className="tw" style={{ maxHeight: 200, overflow: "auto", marginBottom: 12 }}><table><tbody>{gate.violations.slice(0, 40).map((v, i) => <tr key={i}><td className="mono">{v.location}{v.line ? `:${v.line}` : ""}</td><td><span className="sev" style={{ color: HEX[v.severity] }}>{LABEL[v.severity]}</span> {v.algorithm}</td><td>{v.fix}</td></tr>)}</tbody></table></div>}
        <details className="acc"><summary>GitHub Actions workflow file</summary><div><pre className="code">{yaml || "Loading…"}</pre></div></details>
      </section>

      <section className="panel">
        <header><h2>Fix list for manual changes</h2><p>{plan?.code_fixes.length ?? 0} findings with a recommended replacement.</p></header>
        <div className="tw" style={{ maxHeight: 360, overflow: "auto" }}><table><thead><tr><th>Severity</th><th>Location</th><th>Algorithm</th><th>What to do</th></tr></thead>
          <tbody>{plan?.code_fixes.slice(0, 300).map((x, i) => <tr key={i} style={{ cursor: "default" }}><td><span className="sev" style={{ color: HEX[x.severity] }}>{LABEL[x.severity]}</span></td><td className="mono" style={{ wordBreak: "break-all" }}>{x.location}{x.line ? `:${x.line}` : ""}</td><td>{x.algorithm}</td><td>{x.fix}</td></tr>)}</tbody></table></div>
      </section>

      <section className="panel">
        <header><h2>Open a {gl ? "merge request" : "pull request"}</h2><p>Creates a branch with the TLS settings, a remediation report and (optionally) the code fixes, then opens a real {gl ? "merge request on GitLab" : "pull request on GitHub"}. Your token is used for this request only and is never stored. {gl ? "GitLab needs the api scope." : "GitHub needs write access to contents and pull requests."}</p></header>
        <div className="row"><div className="seg" role="group" aria-label="Provider"><button aria-pressed={!gl} onClick={() => setProvider("github")}>GitHub</button><button aria-pressed={gl} onClick={() => setProvider("gitlab")}>GitLab</button></div>
          {gl && <><label htmlFor="gu">GitLab address</label><input id="gu" type="text" style={{ maxWidth: 280 }} value={glUrl} onChange={(e) => setGlUrl(e.target.value)} /></>}</div>
        <label className="check"><input type="checkbox" checked={apply} onChange={(e) => setApply(e.target.checked)} /><span>Apply the automatic code fixes to the repository files. Review the diff before merging.</span></label>
        <div className="grid g2"><div><label className="f" htmlFor="gr">{gl ? "Project (group/name)" : "Repository (owner/name)"}</label><input id="gr" type="text" placeholder={gl ? "your-group/payments" : "your-org/payments-service"} value={repo} onChange={(e) => setRepo(e.target.value)} /></div>
          <div><label className="f" htmlFor="gb">Base branch <small>blank = default branch</small></label><input id="gb" type="text" value={base} onChange={(e) => setBase(e.target.value)} /></div></div>
        <label className="f" htmlFor="gt">{gl ? "GitLab access token" : "GitHub token"}</label>
        <input id="gt" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
        <div style={{ marginTop: 16 }}><button className="btn" disabled={busy || !repo || !token || !plan} onClick={open}>{busy ? "Opening…" : gl ? "Open merge request" : "Open pull request"}</button></div>
        {pr && <div className="ok-note" style={{ marginTop: 16 }} role="status"><p>Created: <a href={pr.url} target="_blank" rel="noreferrer">{pr.url}</a> ({pr.files_changed} files, {pr.fixes_applied.length} code fixes applied{pr.fixes_skipped.length ? `, ${pr.fixes_skipped.length} skipped` : ""})</p>
          {pr.fixes_applied.length > 0 && <div style={{ marginTop: 12, maxHeight: 260, overflow: "auto" }}>{pr.fixes_applied.slice(0, 20).map((x, i) => <Diff key={i} x={x} />)}</div>}</div>}
      </section>
    </div>
  );
}
