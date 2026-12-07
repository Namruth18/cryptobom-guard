import React, { useEffect, useState } from "react";
import Launchpad from "./components/Launchpad.jsx";
import Dashboard from "./components/Dashboard.jsx";
import Remediation from "./components/Remediation.jsx";
import CbomViewer from "./components/CbomViewer.jsx";
import History from "./components/History.jsx";
import { IconScan, IconGauge, IconFix, IconBom, IconClock, Mark } from "./components/Icons.jsx";
import { useStored } from "./utils.js";

const TABS = [["scan", "Scan", IconScan], ["dash", "Results", IconGauge], ["fix", "Fix", IconFix], ["cbom", "CBOM", IconBom], ["hist", "History", IconClock]];

export default function App() {
  const [tab, setTab] = useState("scan");
  const [result, setResult] = useState(null);
  const [advanced, setAdvanced] = useStored("cbg-advanced", false);
  const [up, setUp] = useState(null);

  useEffect(() => {
    let live = true;
    const ping = () => fetch("/api/health").then((r) => live && setUp(r.ok)).catch(() => live && setUp(false));
    ping(); const t = setInterval(ping, 15000);
    return () => { live = false; clearInterval(t); };
  }, []);

  return (
    <>
      <a className="skip" href="#content">Skip to content</a>
      <header className="mast">
        <div className="brand"><Mark /><div><b>CryptoBOM-Guard</b><span>Know which cryptography quantum computers will break</span></div></div>
        <div className="grow" />
        <span className="status" role="status"><i className={"dot " + (up === null ? "" : up ? "ok" : "bad")} />{up === null ? "Checking server" : up ? "Server ready" : "Server offline"}</span>
        <div className="mode" role="group" aria-label="Interface mode">
          <button aria-pressed={!advanced} onClick={() => setAdvanced(false)}>Simple</button>
          <button aria-pressed={advanced} onClick={() => setAdvanced(true)}>Advanced</button>
        </div>
      </header>
      <nav className="tabs" role="tablist" aria-label="Sections">
        {TABS.map(([id, label, Icon]) => <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}><Icon />{label}</button>)}
      </nav>
      <main id="content">
        {up === false && <div className="wrap" style={{ marginBottom: 22 }}><div className="err" role="alert">The scan server is not running. In the backend terminal run: <code>uvicorn main:app --host 127.0.0.1 --port 8765</code></div></div>}
        {tab === "scan" && <Launchpad advanced={advanced} setAdvanced={setAdvanced} onResult={(r) => { setResult(r); setTab("dash"); }} />}
        {tab === "dash" && <Dashboard result={result} advanced={advanced} goScan={() => setTab("scan")} />}
        {tab === "fix" && <Remediation result={result} />}
        {tab === "cbom" && <CbomViewer result={result} />}
        {tab === "hist" && <History current={result} onOpen={(r) => { setResult(r); setTab("dash"); }} />}
      </main>
    </>
  );
}
