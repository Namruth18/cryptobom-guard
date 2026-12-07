# Browser test
Drives the real frontend against the real backend with headless Chrome (puppeteer-core).

Linux (everything automatic, uses a bundled Chromium):
    npm install
    ./run_all.sh            # starts mock GitHub/GitLab + local TLS server + backend + frontend, runs 19 steps, stops everything

Windows / macOS (use your own Chrome):
    1. python prepare.py > prep.json          (keeps running: mock GitHub/GitLab API and a local TLS server)
    2. start the backend with CRYPTOBOM_GITHUB_API=<"git" url from prep.json> and CRYPTOBOM_DB=<temp file>
    3. start the frontend (npm run dev in ../frontend)
    4. set CHROME_PATH to chrome.exe / Google Chrome and run: node run.mjs
Screenshots are written to ./shots. ONLY="regex" runs a subset of steps; DEBUG=1 prints filter traces.
