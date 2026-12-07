# CryptoBOM-Guard    https://cryptobom-guard-1.onrender.com/

Cryptographic inventory, CycloneDX 1.6 CBOM and post-quantum readiness. Every feature works on real inputs
(uploaded files, git repos, live TLS handshakes, packet captures, Kubernetes clusters).

## Run it (VS Code terminals)

Backend (Terminal 1):
    cd backend
    python -m venv .venv
    .venv\Scripts\activate           (macOS/Linux: source .venv/bin/activate)
    pip install -r requirements.txt
    python -m pytest tests -q        (all tests should pass)
    python audit.py                  (detection audit against the mock multi-service repo)
    uvicorn main:app --host 127.0.0.1 --port 8765

Frontend (Terminal 2):
    cd frontend
    npm install
    npm run dev                      -> http://localhost:5173
(If you run the backend on another port: set CRYPTOBOM_API=http://127.0.0.1:PORT before npm run dev.)

## Deploy to Render
This repository includes a Render Blueprint and a Docker build that serves the frontend and FastAPI backend from one web service.

1. Push this project to your GitHub repository.
2. In Render, choose **New → Blueprint**, connect the GitHub repository, and apply the `render.yaml` configuration.
3. Wait for the service health check at `/api/health` to pass, then open the service's `onrender.com` URL.

The Blueprint uses Render's free instance. Its filesystem is temporary, so scan history stored in SQLite can be lost when the service restarts or redeploys. Use a paid instance with a persistent disk and set `CRYPTOBOM_DB` to a path on that disk if scan history must persist. Features that require local packet-capture privileges or host tools may not be available in the hosted service.

## Using it
* **Simple mode** (default): pick Files, Repository, Website or Paste code, press *Scan now*.
* **Advanced mode** (switch in the top bar, remembered between visits): all inputs at once plus owners and CODEOWNERS, the
  harvest-now-decrypt-later (Mosca) model, Tier-0 patterns, ignore patterns and size limits, Kubernetes, passive packet capture,
  CSV / SARIF export, and a live "what works on this computer" check.
* Results open with the **seal**: an engraved rosette that stays intact when readiness is high and fractures as risk grows.

## Browser test (optional)
`e2e/` drives the real UI in headless Chrome against the real backend (scan, filters, drawer, exports, GitHub and GitLab PRs against
a mock API, CBOM validation, history, mobile layout, keyboard, reduced motion, offline banner). On Linux: `cd e2e && npm install && ./run_all.sh`.
On Windows/macOS set `CHROME_PATH` to your Chrome and start the servers yourself (see e2e/README.md).

## Features
| Area | What it does |
|---|---|
| Source scanner | Python (ast), Java / Go / C / C++ (tree-sitter), JS and others (lexical); configs, certs, keys, manifests |
| Binary scanner | AES/SHA/MD5/DES/Blowfish constants, DER OIDs, OpenSSL symbols, .class constants, zips, Docker image tars |
| Live TLS | Real handshakes, legacy version + weak cipher probes, certificate chain, trust, hybrid-PQC group (OpenSSL 3.5+ CLI) |
| Passive TLS | Reads a .pcap/.pcapng or live traffic (Npcap/libpcap + admin): exact suite, version, key-exchange group, TLS<=1.2 certificates |
| Kubernetes | kubectl, read-only: Ingress policy, TLS secrets (certificates only), TLS ConfigMaps, images (optional deep scan) |
| Ownership | User rules > CODEOWNERS in the scanned repo > default owner; per-asset owner in UI and CBOM |
| CBOM | CycloneDX 1.6, validated against the official strict schema |
| Scoring | 0-100 readiness, harvest-now-decrypt-later (Mosca) exposure, Tier-0 patterns |
| Advanced | Ignore patterns, size limits, CSV + SARIF export, system self-check |
| History | Every scan is saved (SQLite, backend/data); progress chart and scan-to-scan comparison |
| Remediation | Hybrid PQC TLS configs, automatic verified code fixes, real GitHub PR or GitLab MR |
| CI gate | `python backend/gate.py --base origin/main --fail-on CRITICAL` + .github/workflows/cryptobom-gate.yml |

## Notes
* Only scan systems you own or may test. Set `CRYPTOBOM_BLOCK_PRIVATE=1` to stop the server probing private addresses.
* Live capture needs Npcap (Windows) and an administrator VS Code / terminal; otherwise analyse a .pcap file.
* Third-party folders (node_modules, vendor) are skipped unless "Include third-party dependency folders" is ticked.
