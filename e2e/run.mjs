// End-to-end browser test: drives the real UI against the real backend (see README.md for how to start everything).
import chromium from "@sparticuz/chromium";
import puppeteer from "puppeteer-core";
import fs from "fs"; import path from "path";

const BASE = process.env.BASE || "http://localhost:5173";
const FILES = path.resolve("files"), SHOTS = process.env.SHOTS || "shots";
const prep = JSON.parse(fs.readFileSync(process.env.PREP || "prep.json"));
fs.mkdirSync(SHOTS, { recursive: true });
const browser = await puppeteer.launch({ executablePath: process.env.CHROME_PATH || await chromium.executablePath(), args: [...chromium.args, "--no-sandbox"], headless: process.env.CHROME_PATH ? true : "shell", defaultViewport: { width: 1440, height: 1000 } });
const ctx = browser.defaultBrowserContext();
await ctx.overridePermissions(BASE, ["clipboard-read", "clipboard-write"]).catch(() => {});
const page = await browser.newPage();
const consoleErrors = [];
page.on("pageerror", (e) => consoleErrors.push("pageerror: " + e.message));
page.on("console", (m) => { if (m.type() === "error" && !/favicon|Failed to load resource/.test(m.text())) consoleErrors.push("console: " + m.text()); });

const results = [];
async function step(name, fn) {
  if (process.env.ONLY && !new RegExp(process.env.ONLY).test(name)) return;
  const t = Date.now();
  try { await fn(); results.push([name, true, Date.now() - t]); console.log("  PASS", name); }
  catch (e) { results.push([name, false, 0, e.message]); console.log("  FAIL", name, "->", e.message.split("\n")[0]); const shown = await page.$eval(".err", (x) => x.innerText).catch(() => ""); if (shown) console.log("      page error:", shown.slice(0, 300)); await page.screenshot({ path: `${SHOTS}/FAIL-${results.length}.png` }).catch(() => {}); }
}
const ok = (c, m) => { if (!c) throw new Error(m); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitText = (t, timeout = 30000) => page.waitForFunction((x) => document.body.innerText.includes(x), { timeout }, t);
async function clickText(sel, text, root = page) {
  for (const el of await root.$$(sel)) { const tx = await el.evaluate((e) => e.textContent.trim()); if (tx === text || tx.includes(text)) { await el.click(); return; } }
  throw new Error(`no ${sel} with text "${text}"`);
}
const count = (sel) => page.$$eval(sel, (e) => e.length);
const tab = (name) => clickText('[role="tab"]', name);
async function typeInto(sel, text) { await page.click(sel, { clickCount: 3 }); await page.keyboard.press("Backspace"); await page.type(sel, text); }
const results_ready = () => page.waitForSelector(".hero h1", { timeout: 120000 });
async function shot(n, full = true) { await page.screenshot({ path: `${SHOTS}/${n}.png`, fullPage: full }); }

console.log("CryptoBOM-Guard browser test:", BASE);
await page.goto(BASE, { waitUntil: "networkidle0" });
await page.evaluate((adv) => { localStorage.clear(); if (adv) localStorage.setItem("cbg-advanced", "true"); }, !!process.env.ONLY); await page.reload({ waitUntil: "networkidle0" });

await step("loads, server detected, five tabs, Simple mode by default", async () => {
  await waitText("Server ready");
  ok((await count('[role="tab"]')) === 5, "expected 5 tabs");
  ok(await page.$eval('.mode button:first-child', (b) => b.getAttribute("aria-pressed") === "true"), "Simple should be on");
  ok(!(await page.evaluate(() => document.body.innerText.includes("Advanced options"))), "advanced panel must be hidden in Simple mode");
  await sleep(2200); await shot("01-launchpad-simple", false);
});

await step("Simple: paste code, scan, headline + seal + severity strip + treemap", async () => {
  await clickText(".seg button", "Paste code");
  await page.type('textarea[aria-label="Code to scan"]', "import hashlib\nhashlib.md5(b'x')\n");
  await clickText("button", "Scan now");
  await results_ready();
  const h = await page.$eval(".hero h1", (e) => e.textContent);
  ok(/already broken/.test(h), "headline: " + h);
  ok(await page.$(".seal svg path.seal-draw"), "seal should be drawn");
  ok((await count(".strip button")) >= 1 && (await count(".tm button")) >= 1, "strip and treemap");
  await shot("02-results-simple");
});

await step("detail drawer opens from a row and closes with Escape", async () => {
  await page.click("tbody tr");
  await page.waitForSelector('[role="dialog"]');
  ok((await page.$eval('[role="dialog"]', (d) => d.innerText)).includes("MD5"), "drawer content");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector('[role="dialog"]'));
});

await step("Advanced: reveals all options; System status runs real checks", async () => {
  await tab("Scan"); await clickText(".mode button", "Advanced");
  await waitText("Advanced options"); await clickText("summary", "What works on this computer");
  await waitText("Rust Tree-sitter parser");
  ok((await count(".sys .dot.ok")) >= 4, "at least 4 capabilities should be ready");
  await shot("03-launchpad-advanced");
});

await step("Advanced: Kubernetes without kubectl gives a clear error", async () => {
  await clickText("summary", "Kubernetes cluster");
  const boxes = await page.$$(".acc input[type=checkbox]");
  for (const b of boxes) { const label = await b.evaluate((e) => e.parentElement.innerText); if (label.startsWith("Scan the cluster")) { await b.click(); break; } }
  await clickText("button", "Scan now");
  await page.waitForSelector(".err");
  ok((await page.$eval(".err", (e) => e.innerText)).toLowerCase().includes("kubectl"), "should mention kubectl");
  for (const b of await page.$$(".acc input[type=checkbox]")) { const label = await b.evaluate((e) => e.parentElement.innerText); if (label.startsWith("Scan the cluster")) { await b.click(); break; } }
});

await step("Advanced: packet-capture panel responds (interfaces or a clear error)", async () => {
  await clickText("summary", "Passive capture of live traffic");
  await clickText("button", "List network interfaces");
  await page.waitForFunction(() => document.querySelector('select[aria-label="Network interface"]') || document.querySelector(".err"), { timeout: 20000 });
});

await step("Advanced: big scan (files + pcap + live TLS + owners + Tier-0)", async () => {
  await page.evaluate(() => location.reload()); await page.waitForSelector("#file-input", { hidden: true }).catch(() => {});
  await waitText("Advanced options");
  const input = await page.$("#file-input");
  await input.uploadFile(...["mock-multiservice.zip", "legacy_crypto.bin", "payments.tar", "vendor-drop.zip", "legacy.pem", "traffic.pcap"].map((f) => path.join(FILES, f)));
  await waitText("traffic.pcap");
  await typeInto("#hosts", `127.0.0.1:${prep.tls_port}`);
  await typeInto("#rules", "legacy_crypto.bin = Mainframe"); await typeInto("#t0", "payments"); await typeInto("#project", "e2e-audit");
  await clickText("button", "Scan now"); await results_ready();
  const t = Date.now(); await sleep(1500);
  ok((await count(".tm button")) >= 8, "treemap tiles: " + (await count(".tm button")));
  ok((await count("svg.graph circle")) >= 8, "graph circles");
  ok((await count(".heat .hr")) >= 4, "owner rows");
  ok((await count(".cert")) >= 1, "certificates");
  ok((await count(".tls")) >= 2, "tls cards (live + passive)");
  const body = await page.evaluate(() => document.body.innerText);
  for (const s of ["seen on the wire", "Hybrid post-quantum key exchange", "@payments-team", "Mainframe", "Tier-0", "OID"]) ok(body.includes(s), "missing: " + s);
  ok((await count("tbody tr")) >= 10, "inventory rows");
  await shot("04-results-advanced");
  await page.evaluate(() => scrollTo(0, 0)); await sleep(2200); await page.screenshot({ path: `${SHOTS}/04b-hero.png` });
  await page.evaluate(() => document.querySelector(".tm").scrollIntoView()); await sleep(300); await page.screenshot({ path: `${SHOTS}/04c-charts.png` });
  await page.evaluate(() => document.querySelector(".heat").scrollIntoView()); await sleep(300); await page.screenshot({ path: `${SHOTS}/04d-owners-certs.png` });
});

const trace = async (l) => { if (process.env.DEBUG) console.log("   [" + l + "]", (await page.$eval(".filters", (e) => e.innerText.replace(/\n/g, " | "))).slice(-90), "| rows:", await count("tbody tr")); };
await step("filters: treemap tile, severity, search, owner", async () => {
  const before = await count("tbody tr"); await trace("start");
  for (const el of await page.$$(".tm button")) { if ((await el.evaluate((e) => e.title)).startsWith("MD5")) { await el.click(); break; } }
  await waitText("Algorithm: MD5"); await trace("tile");
  const md5 = await count("tbody tr"); ok(md5 > 0 && md5 < before, `md5 rows ${md5} vs ${before}`);
  await clickText("button", "Algorithm: MD5"); await trace("chip");
  await clickText(".seg button", "Critical"); await trace("critical");
  const rows = await page.$$eval("tbody tr", (r) => r.slice(0, 8).map((x) => x.innerText));
  ok(rows.length && rows.every((r) => r.includes("Critical")), "severity filter");
  await clickText(".seg button", "All"); await trace("all");
  await page.type('input[aria-label="Search findings"]', "LegacyPayment");
  await sleep(300); await trace("search");
  const sr = await page.$$eval("tbody tr", (r) => r.map((x) => x.innerText)); ok(sr.length >= 3 && sr.every((r) => r.includes("LegacyPayment")), "search");
  await page.click('input[aria-label="Search findings"]', { clickCount: 3 }); await page.keyboard.press("Backspace");
  await page.select('select[aria-label="Owner"]', "@payments-team"); await sleep(200);
  const or = await page.$$eval("tbody tr", (r) => r.map((x) => x.innerText)); ok(or.length > 0 && or.every((r) => r.includes("@payments-team")), "owner filter");
  await page.select('select[aria-label="Owner"]', "ALL");
});

await step("exports: CSV and SARIF download links work", async () => {
  const r = await page.evaluate(async () => {
    const out = {};
    for (const a of document.querySelectorAll("a[download]")) { const res = await fetch(a.href); out[a.textContent.trim()] = [res.status, (await res.text()).slice(0, 80)]; }
    return out;
  });
  ok(r["Export CSV"]?.[0] === 200 && r["Export CSV"][1].startsWith("severity,"), "csv " + JSON.stringify(r));
  ok(r["Export SARIF"]?.[0] === 200 && r["Export SARIF"][1].includes("sarif"), "sarif");
});

await step("Fix tab: diffs, config tabs, copy, build gate, workflow", async () => {
  await tab("Fix"); await waitText("Hybrid post-quantum TLS settings");
  await page.waitForFunction(() => document.querySelector(".diff") || document.body.innerText.includes("No lines in this scan"), { timeout: 20000 });
  await clickText(".seg button", "apache"); ok((await page.$eval("pre.code", (e) => e.innerText)).includes("SSLOpenSSLConfCmd"), "apache config");
  await page.bringToFront(); await clickText("button", "Copy settings");
  await page.waitForFunction(() => document.body.innerText.includes("Copied") || document.body.innerText.includes("blocked copying"), { timeout: 5000 });
  if (!(await page.evaluate(() => document.body.innerText.includes("Copied")))) console.log("   (note: headless Chrome refused clipboard access; the app showed its friendly fallback message)");
  await page.select("#fo", "CRITICAL,HIGH"); await page.waitForSelector(".status-pill.FAILED");
  await clickText("summary", "GitHub Actions workflow file"); await page.waitForFunction(() => document.body.innerText.includes("CryptoBOM Policy Gate"));
  await shot("05-fix");
});

await step("PR flow: GitHub pull request with verified automatic fixes", async () => {
  await tab("Scan"); await waitText("Advanced options");
  await (await page.$("#file-input")).uploadFile(path.join(FILES, "proj.zip")); await typeInto("#project", "pr-demo");
  await clickText("button", "Scan now"); await results_ready(); await tab("Fix");
  await page.waitForFunction(() => document.querySelectorAll(".diff").length >= 5, { timeout: 20000 });
  await typeInto("#gr", "o/r"); await typeInto("#gt", "tok");
  await clickText("button", "Open pull request");
  await page.waitForSelector(".ok-note a", { timeout: 30000 });
  const t = await page.$eval(".ok-note", (e) => e.innerText);
  ok(t.includes("github.example/pull/7") && /(\d+) code fixes applied/.test(t) && +t.match(/(\d+) code fixes applied/)[1] >= 8, t);
  ok((await page.$eval("#gt", (e) => e.value)) === "", "token must be cleared after use");
  await shot("06-pr");
});

await step("PR flow: GitLab merge request", async () => {
  await clickText(".seg button", "GitLab"); await typeInto("#gu", prep.git); await typeInto("#gr", "grp/proj"); await typeInto("#gt", "tok");
  await clickText("button", "Open merge request");
  await page.waitForFunction(() => document.body.innerText.includes("gitlab.example/mr/3"), { timeout: 30000 });
});

await step("CBOM tab: stats, schema validation, raw/tree toggle", async () => {
  await tab("CBOM"); await waitText("Cryptographic bill of materials");
  await clickText("button", "Check against the CycloneDX 1.6 schema"); await waitText("Schema valid", 30000);
  await clickText("button", "Raw JSON"); ok((await page.$eval("pre.code", (e) => e.innerText)).includes('"bomFormat": "CycloneDX"'), "raw json");
  await clickText("button", "Tree view"); ok(await page.$(".tree"), "tree");
  ok((await count(".tag")) >= 2, "stat tags");
});

await step("History: progress chart, compare two scans, reopen a scan", async () => {
  for (const code of ["import hashlib\nhashlib.md5(b'x')\n", "import hashlib\nhashlib.sha256(b'x')\n"]) {
    await tab("Scan"); await waitText("Advanced options");
    await page.type('textarea[aria-label="Code to scan"]', code); await typeInto("#project", "hist-demo");
    await clickText("button", "Scan now"); await results_ready(); await sleep(400);
  }
  await tab("History"); await waitText("Progress"); await page.select("#tg", "hist-demo"); await sleep(500);
  ok(await page.$("svg.chart polyline"), "chart line");
  await clickText("button", "Compare"); await waitText("1 risky assets fixed");
  await clickText("button", "Open"); await results_ready();
  await tab("History"); await shot("07-history");
});

await step("mobile layout: no horizontal overflow on Scan and Results", async () => {
  await page.setViewport({ width: 390, height: 844 });
  for (const t of ["Scan", "Results", "History"]) { await tab(t); await sleep(300); const o = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth); ok(o <= 2, `${t} overflows by ${o}px`); }
  await tab("Results"); await sleep(2400); await shot("08-mobile-results", false);
  await page.setViewport({ width: 1440, height: 1000 });
});

await step("keyboard: Tab reaches controls, rows open on Enter", async () => {
  await tab("Results"); await sleep(200);
  await page.focus("tbody tr"); await page.keyboard.press("Enter"); await sleep(400);
  ok(await page.$('[role="dialog"]'), "Enter must open the drawer and keep it open");
  await page.keyboard.press("Escape"); await page.waitForFunction(() => !document.querySelector('[role="dialog"]'));
  await sleep(200); ok(await page.evaluate(() => document.activeElement.tagName === "TR"), "focus should return to the row");
  await page.keyboard.down("Shift"); await page.keyboard.press("Tab"); await page.keyboard.up("Shift");
  ok(await page.evaluate(() => document.activeElement.tagName !== "BODY" && document.activeElement.tagName !== "TR"), "Shift+Tab should move focus to the previous control");
});

await step("reduced motion: seal shows the final score immediately", async () => {
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  await tab("Scan"); await tab("Results"); await sleep(150);
  const n = await page.$eval(".seal-core b", (e) => e.textContent); ok(/^\d+$/.test(n), "score text: " + n);
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "no-preference" }]);
});

await step("Advanced mode persists across reload", async () => {
  await page.reload({ waitUntil: "networkidle0" });
  ok(await page.$eval(".mode button:last-child", (b) => b.getAttribute("aria-pressed") === "true"), "Advanced should persist");
});

await step("server offline: clear banner with the start command", async () => {
  const p2 = await browser.newPage(); await p2.setRequestInterception(true);
  p2.on("request", (r) => (r.url().includes("/api/") ? r.abort() : r.continue()));
  await p2.goto(BASE, { waitUntil: "domcontentloaded" });
  await p2.waitForFunction(() => document.body.innerText.includes("Server offline") && document.body.innerText.includes("uvicorn main:app"), { timeout: 15000 });
  await p2.close();
});

await browser.close();
const failed = results.filter((r) => !r[1]);
console.log(`\n${results.length - failed.length}/${results.length} steps passed; console errors: ${consoleErrors.length}`);
consoleErrors.slice(0, 8).forEach((e) => console.log("  ", e.slice(0, 200)));
failed.forEach((f) => console.log("FAILED:", f[0], "->", f[3]));
process.exit(failed.length || consoleErrors.length ? 1 : 0);
