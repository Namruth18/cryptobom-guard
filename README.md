# CryptoBOM-Guard

**Automated cryptographic inventory and post-quantum readiness engine.**
Scan code, programs, container images, certificates, live servers, network captures and Kubernetes clusters. Find every cryptographic algorithm in use, rate its risk against quantum computers, produce a standard **Cryptographic Bill of Materials (CBOM)**, and generate the fixes, including a real pull request.

live; https://cryptobom-guard-1.onrender.com

![Results with the readiness seal](docs/screenshots/results-seal.png)

---

## Table of contents

1. [Why this project exists](#1-why-this-project-exists)
2. [What it does](#2-what-it-does)
3. [Screenshots](#3-screenshots)
4. [Architecture](#4-architecture)
5. [Repository layout](#5-repository-layout)
6. [Quick start](#6-quick-start)
7. [Using the app](#7-using-the-app)
8. [How the scanning works](#8-how-the-scanning-works)
9. [How the score and risk are calculated](#9-how-the-score-and-risk-are-calculated)
10. [The CBOM](#10-the-cbom)
11. [Remediation: configs, automatic fixes, pull requests](#11-remediation-configs-automatic-fixes-pull-requests)
12. [CI/CD policy gate](#12-cicd-policy-gate)
13. [History and progress tracking](#13-history-and-progress-tracking)
14. [Ownership](#14-ownership)
15. [Command-line tools](#15-command-line-tools)
16. [API reference](#16-api-reference)
17. [Configuration](#17-configuration)
18. [Testing](#18-testing)
19. [Security and privacy](#19-security-and-privacy)
20. [Known limitations](#20-known-limitations)
21. [Troubleshooting](#21-troubleshooting)
22. [Coverage of the project brief](#22-coverage-of-the-project-brief)
23. [Publishing this project to GitHub](#23-publishing-this-project-to-github)
24. [Roadmap](#24-roadmap)
25. [Glossary](#25-glossary)
26. [License](#26-license)

---

## 1. Why this project exists

Large quantum computers, once they exist, will break the public-key cryptography that protects most of the internet today (RSA, elliptic curves, Diffie-Hellman). Attackers do not need to wait. They can **record encrypted traffic now and decrypt it later**. This is called *Harvest Now, Decrypt Later* (HNDL).

Most organisations cannot answer a basic question: *where do we use vulnerable cryptography?* It is hard-coded in source files, compiled into binaries, baked into container images, and negotiated by live servers. Auditing thousands of services by hand is not realistic.

CryptoBOM-Guard answers that question automatically and tells you what to replace each algorithm with.

---

## 2. What it does

| Capability | Details |
|---|---|
| **Source scanner** | A Rust Tree-sitter engine parses Python, Java, Go, C, C++, and Rust. JavaScript, TypeScript, C#, Ruby, PHP, Kotlin, Swift, and Scala use lexical matching. Reads algorithm names, library calls, key sizes and line numbers; comments are ignored in parsed languages. |
| **Config and key scanner** | nginx, Apache, Dockerfiles and similar (`.conf .cnf .cfg .ini .properties .yml .yaml .toml .sh .env .tf`), PEM and DER certificates, committed private keys, dependency manifests (`requirements.txt`, `go.mod`, `pom.xml`, `package.json` and more). |
| **Binary scanner** | Known constants (AES S-box, SHA-1/256/512, MD5, DES, Blowfish tables), DER-encoded OIDs, embedded OpenSSL and library symbol names, native ELF symbol tables and PE imports/exports/COFF symbols, Java `.class` constants, and embedded OpenSSL versions (flags end-of-life builds). Opens `.zip .jar .war .whl .tar .tgz` and Docker image tars (nested layers). |
| **Live TLS scanner** | Real handshakes: negotiated version, cipher and key-exchange group, certificate chain, trust status, plus probes for legacy protocol versions (TLS 1.0/1.1) and weak ciphers (RC4, 3DES, DES, EXPORT, NULL). Detects hybrid post-quantum key exchange when OpenSSL 3.5+ is installed. |
| **Passive TLS fingerprinter** | Reads `.pcap` / `.pcapng` files or live traffic and parses ClientHello, ServerHello, Certificate and ServerKeyExchange. Reports the exact cipher suite, version and key-exchange group, including hybrid groups such as `X25519MLKEM768`, without connecting to the server. |
| **Kubernetes scanner** | Read-only, through your `kubectl`: Ingress TLS annotations, TLS ConfigMaps, TLS Secrets (the certificate only; private keys are never read), pod image inventory, optional live handshakes to Ingress hosts and optional deep image scans. |
| **Quantum risk scoring** | 0 to 100 readiness score, per-finding risk, Mosca-inequality exposure model, Tier-0 asset flagging. |
| **CBOM generator** | CycloneDX **1.6**, checked against the official strict schema. Algorithms, certificates, protocols and libraries, with severity, quantum status, owners and evidence (file, line, binary offset). |
| **Remediation** | Hybrid post-quantum TLS configs (nginx, Apache, ingress-nginx, Go), verified one-line automatic code fixes, and a real **GitHub pull request** or **GitLab merge request**. |
| **CI/CD gate** | A CLI and GitHub Actions workflow that fails a build only when a change *introduces* a deprecated algorithm. |
| **History** | Every scan is saved to a local database. Progress chart, saved scans, and a scan-to-scan comparison (what was fixed, what is new). |
| **Ownership** | Per-asset owners from your rules, the repository's `CODEOWNERS` file, or a default owner. |
| **Exports** | CBOM (JSON), SARIF 2.1.0 (GitHub/GitLab code scanning), CSV. |
| **Web UI** | React app with Simple and Advanced modes, an engraved "seal" score graphic, treemap, force graph, owner heat map, certificate timeline, TLS endpoint cards, detail drawer, and a live "what works on this computer" check. |

---

## 3. Screenshots

| Scan (Simple mode) | Results |
|---|---|
| ![Scan](docs/screenshots/scan-simple.png) | ![Charts](docs/screenshots/results-charts.png) |

The seal is generated from your scan. A high readiness score gives an intact rosette and a full green ring. A low score fractures the pattern with red cracks, and the outer ring is split by severity.

On phones the layout reflows to a single column:

<img src="docs/screenshots/mobile.png" alt="Mobile results" width="260">

---

## 4. Architecture

```mermaid
flowchart LR
  subgraph Browser["Browser: React + Vite (port 5173)"]
    UI["Launchpad / Results / Fix / CBOM / History"]
  end
  subgraph API["FastAPI server (port 8765)"]
    MAIN["main.py<br/>REST endpoints"]
    SCAN["scanner_engine.py<br/>source / config / binary / archive / TLS"]
    SNIF["sniffer.py + Go/gopacket<br/>passive TLS (pcap, live)"]
    K8S["k8s_scanner.py<br/>kubectl, read-only"]
    RULES["rules.py<br/>algorithm knowledge + scoring"]
    OWN["ownership.py"]
    CBOM["cbom_builder.py<br/>CycloneDX 1.6"]
    REM["remediator.py<br/>configs, auto-fixes, PR / MR"]
    HIST["history.py<br/>SQLite"]
    EXP["exporters.py<br/>CSV, SARIF"]
  end
  UI -- "/api (Vite proxy)" --> MAIN
  MAIN --> SCAN --> RULES
  MAIN --> SNIF --> RULES
  MAIN --> K8S --> SCAN
  MAIN --> OWN
  MAIN --> CBOM
  MAIN --> REM
  MAIN --> HIST
  MAIN --> EXP
  SCAN -. "live handshakes" .-> NET[("Servers / hosts")]
  REM -. "REST" .-> GIT[("GitHub / GitLab")]
  K8S -. "kubectl" .-> CLUSTER[("Kubernetes")]
  GATE["gate.py (CI)"] --> SCAN
```

Data flow for one scan:

1. The UI sends files, code, hosts, a repository URL and options to `POST /api/scan`.
2. `scanner_engine.py` runs every applicable layer and produces **findings**.
3. `ownership.py` assigns an owner to each finding.
4. `rules.py` classifies each algorithm and computes the score and Mosca exposure.
5. `cbom_builder.py` builds the CycloneDX document; `history.py` saves the scan.
6. The UI renders the result. Remediation, exports and PRs work from the saved scan.

---

## 5. Repository layout

```
CryptoBOM-Guard-Web/
├── README.md
├── .gitignore
├── .github/workflows/cryptobom-gate.yml   CI policy gate
├── docs/screenshots/                      images used by this README
├── backend/                               Python 3 + FastAPI
│   ├── main.py                            REST API
│   ├── scanner_engine.py                  source, config, cert, binary, archive and live-TLS scanning
│   ├── rules.py                           algorithm knowledge base, classification, scoring, gate logic
│   ├── sniffer.py                         passive TLS fingerprinter (pcap and live capture)
│   ├── k8s_scanner.py                     Kubernetes scanner (kubectl)
│   ├── ownership.py                       CODEOWNERS and custom ownership rules
│   ├── cbom_builder.py                    CycloneDX 1.6 builder, schema validation
│   ├── remediator.py                      configs, automatic fixes, GitHub PR, GitLab MR
│   ├── history.py                         SQLite scan history and comparison
│   ├── exporters.py                       CSV and SARIF
│   ├── system_check.py                    "what works on this machine" diagnostics
│   ├── gate.py                            CI gate command-line tool
│   ├── rust-scanner/                      Rust Tree-sitter source scanner (Python, Java, Go, C/C++, Rust)
│   ├── go-sniffer/                        Go/gopacket passive TLS fingerprinter
│   ├── audit.py                           detection audit against a mock multi-service repo
│   ├── audit_fixture/                     the mock repo with hidden weak ciphers and safe decoys
│   ├── tests/                             pytest suite
│   └── requirements.txt
├── frontend/                              React 18 + Vite + D3
│   ├── package.json
│   ├── vite.config.js                     dev server and /api proxy
│   └── src/
│       ├── App.jsx                        masthead, tabs, Simple/Advanced switch
│       ├── styles.css                     design system
│       ├── api.js, utils.js
│       └── components/                    Launchpad, Dashboard, Seal, Remediation, CbomViewer, History,
│                                          Drawer, SystemStatus, viz/ (Treemap, graph, heat map, ...)
└── e2e/                                   headless-Chrome end-to-end browser test
```

---

## 6. Quick start

### Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.10 or newer (tested on 3.12) | backend |
| Rust | 1.90 or newer | Tree-sitter source scanner |
| Go | 1.23 or newer (optional locally; built into Docker) | Go TLS fingerprinter |
| Node.js | 18 or newer (tested on 22) | frontend |
| git | any | repository scanning, CI gate |
| OpenSSL | 3.5 or newer (optional) | definitive hybrid post-quantum detection on live hosts |
| Npcap (Windows) / libpcap | optional | live packet capture (needs administrator or root) |
| kubectl | optional | Kubernetes scanning |
| Docker | optional | deep scan of cluster images |

The **System status** panel in Advanced mode shows which of these are ready on your machine.

### 1. Get the code

```bash
git clone https://github.com/<your-user>/CryptoBOM-Guard-Web.git
cd CryptoBOM-Guard-Web
```

If you downloaded a zip instead, extract it and make sure the folder you open contains `backend` and `frontend` directly. Extracting often creates one extra nested folder.

### 2. Start the backend (Terminal 1)

**Windows (PowerShell):**

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cargo build --release --locked --manifest-path rust-scanner/Cargo.toml
# Optional: build the Go parser; otherwise Python/Scapy remains the fallback.
go build -o go-sniffer/cryptobom-go-sniffer.exe ./go-sniffer
$env:CRYPTOBOM_GO_SNIFFER = (Resolve-Path .\go-sniffer\cryptobom-go-sniffer.exe)
uvicorn main:app --host 127.0.0.1 --port 8765
```

If PowerShell blocks the activation script, run this once and try again:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

**macOS / Linux:**

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cargo build --release --locked --manifest-path rust-scanner/Cargo.toml
# Optional: build the Go parser; otherwise Python/Scapy remains the fallback.
go build -o go-sniffer/cryptobom-go-sniffer ./go-sniffer
export CRYPTOBOM_GO_SNIFFER="$PWD/go-sniffer/cryptobom-go-sniffer"
uvicorn main:app --host 127.0.0.1 --port 8765
```

Wait for `Uvicorn running on http://127.0.0.1:8765`, then leave this terminal open. Check it at <http://127.0.0.1:8765/api/health> (it returns `{"status":"ok"}`). Interactive API docs are at <http://127.0.0.1:8765/docs>.

### 3. Start the frontend (Terminal 2)

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>.

The default backend port is **8765** (port 8000 is blocked or reserved on many Windows machines). If you use another port, tell the frontend:

```powershell
$env:CRYPTOBOM_API = "http://127.0.0.1:9000"; npm run dev      # PowerShell
CRYPTOBOM_API=http://127.0.0.1:9000 npm run dev                # macOS / Linux
```

### 4. Run your first scan

Open the **Scan** tab, choose **Paste code**, set the file name to `test.py` and paste:

```python
import hashlib
hashlib.md5(b"hello")
hashlib.sha256(b"hello")
```

Press **Scan now**. You should see MD5 rated **Critical** and SHA-256 rated **Safe**.

### Everyday use

You only need to start the two servers again next time (steps 2 and 3, without `pip install` or `npm install`).

---

## 7. Using the app

The top bar has a **Simple / Advanced** switch (remembered between visits) and a server status indicator.

### Scan tab

**Simple mode** shows one input at a time:

- **Files**: drop source files, configs, certificates, programs (`.exe .so .class`), `.zip` projects, Docker image tars (`docker save`), and `.pcap` captures.
- **Repository**: a public git `https` URL (cloned shallowly, scanned, then deleted).
- **Website**: one or more hosts (`example.com`, `host:8443`) for live TLS tests.
- **Paste code**: a snippet; the file name's ending sets the language.

Give the scan a **Project name** so repeated scans are tracked together on the History tab.

**Advanced mode** shows all inputs at once and adds:

| Section | What you can set |
|---|---|
| Owners and risk model | Default owner, ownership rules (`pattern = owner`), Tier-0 patterns, years data must stay secret, years your migration takes, years until a quantum computer |
| Scan limits | Include third-party folders (`node_modules`, `vendor`), ignore patterns (`tests/`, `*.generated.py`), maximum file size |
| Kubernetes cluster | context, namespace, probe Ingress hosts, deep-scan images |
| Passive capture | pick a network interface and capture live TLS handshakes for N seconds |
| What works on this computer | live self-check of every optional capability |

### Results tab

- **Hero**: the seal with your score, a plain-language headline, the Mosca timeline, and a severity strip (click a segment to filter).
- **What is in use**: treemap of algorithms (click a tile to filter).
- **Where it lives**: findings by layer.
- **Constellation**: files and hosts linked to the algorithms they use (drag, zoom).
- **Who owns the risk**: owner by severity heat map (click a name to filter).
- **Certificates**: expiry timeline with weak keys flagged.
- **Network endpoints**: protocol ladder, cipher, key-exchange group, hybrid post-quantum status, certificate trust.
- **Inventory**: sortable, filterable table. Click a row (or press Enter) for the detail drawer: rationale, OID, classical strength, NIST quantum level, replacement, evidence. Export CSV or SARIF from here.

### Fix tab

Automatic code fix previews as before/after diffs, hybrid post-quantum TLS settings with a copy button, the build gate preview, a manual fix list, and the pull request / merge request form.

### CBOM tab

Statistics, download `cbom.json`, SARIF and CSV, a schema check against CycloneDX 1.6, and a tree or raw JSON view.

### History tab

Progress chart per project, saved scans (open or delete), and a comparison of any two scans.

---

## 8. How the scanning works

### Source code

1. **Parse.** Python uses the standard `ast` module. Java, Go and C/C++ use tree-sitter syntax trees. Other languages fall back to careful lexical matching.
2. **Match.** String literals (for example `"DES/ECB/PKCS5Padding"`, `"SHA256withRSA"`, `"crypto/md5"`) and identifiers or dotted names (`hashlib.md5`, `EVP_des_cbc`, `rsa.GenerateKey`, `tls.VersionTLS10`) are matched against the knowledge base in `rules.py`.
3. **Understand context.** Key sizes are read from nearby lines (`key_size=1024`, `initialize(1024)`, `GenerateKey(rand.Reader, 1024)`, `RSA_generate_key_ex(rsa, 1024, ...)`). Comments are ignored. Constants that *disable* a protocol (`SSL_OP_NO_SSLv2`) are not counted as usage.
4. **Report.** Each finding has file, line, algorithm, key size, severity, quantum status, replacement and the evidence line.

### Configs, certificates and keys

Config files are checked for legacy protocols (`ssl_protocols TLSv1 TLSv1.1`), weak cipher lists (negations such as `!MD5` are respected) and weak key generation commands (`openssl genrsa 1024`, `ssh-keygen -b 1024`). PEM and DER certificates are parsed with the `cryptography` library: key type and size, signature hash, expiry, trust chain fields. Committed private keys are reported.

### Compiled programs and archives

Binaries are scanned for known algorithm constants, DER-encoded OIDs, and embedded library symbols. ELF `.symtab` / `.dynsym` entries and PE import, export, and COFF symbol tables are parsed directly. Archives (`.zip .jar .war .whl .tar .tgz`) and Docker image tars are opened recursively (up to 3 levels), including each image layer. Paths look like `image.tar!/layer.tar!/app/old.py`.

### Third-party code and noise control

To avoid thousands of findings you cannot fix, these are **skipped by default**: `node_modules`, `vendor`, `site-packages`, `bower_components`, `Pods`, `.git`, virtual environments, build caches, `.d.ts` files, minified bundles, lock files and images. Tick *Include third-party dependency folders* to scan them. Add your own `ignore patterns` in Advanced mode.

### Live TLS

For each host the server opens real connections to record the negotiated version, cipher and certificate chain, then probes each protocol version (1.0 to 1.3) separately and tries weak cipher families. A separate connection checks whether the certificate chains to a trusted root. If an OpenSSL 3.5+ CLI is installed, a final handshake reveals the key-exchange group so hybrid post-quantum groups (`X25519MLKEM768`) are detected definitively. Without it the result is shown as **Unknown**, never guessed.

### Passive capture

The Go/gopacket fingerprinter reads `.pcap` and `.pcapng` files and extracts ClientHello/ServerHello negotiation and visible X.509 certificate metadata; Python/Scapy remains the fallback. In Docker, live capture is built with libpcap. For a local Go build, file parsing works without libpcap; live capture uses Scapy unless you build with `-tags libpcap` and have the native libpcap/Npcap development libraries. TLS 1.3 encrypts certificates, so passive certificates are only visible for TLS 1.2 and earlier flows.

### Kubernetes

Uses `kubectl get ... -o json` only (read-only). TLS Secrets are read for `tls.crt` only; `tls.key` is discarded before it is decoded.

---

## 9. How the score and risk are calculated

### Severity classes

| Severity | Meaning | Examples |
|---|---|---|
| **Critical** | Broken today | MD5, SHA-1, DES, 3DES, RC4, RSA below 2048 bits, SSLv3, TLS 1.0 / 1.1, NULL or EXPORT ciphers |
| **High** | Broken by a quantum computer, and used for key exchange or encryption | RSA, DH, ECDH, X25519 (classical only) |
| **Medium** | Quantum-vulnerable but signature-only, or otherwise weak | ECDSA, Ed25519, DSA, HMAC-SHA1 |
| **Low** | Acceptable today, with a note | AES-128 (Grover), AES with unknown key size, TLS 1.2, pre-standard Kyber/Dilithium |
| **Safe** | Quantum-resistant | AES-256, ChaCha20, SHA-256/384/512, SHA-3, ML-KEM, ML-DSA, SLH-DSA, hybrid `X25519MLKEM768`, TLS 1.3 |

### Readiness score (0 to 100)

1. Unique assets are counted once per `(layer, location, algorithm)`.
2. Each asset earns points by severity: Safe 100, Low 85, Medium 55, High 25, Critical 0.
3. The score is the **average** of those points.
4. If the Mosca inequality is violated and harvest-now-decrypt-later assets exist, 3 points per such asset are subtracted (at most 15).

A scan that finds no cryptography has **no score** (shown as "nothing found") rather than a misleading 100.

### Mosca inequality

`X + Y > Z` means exposure, where **X** is how long the data must stay confidential, **Y** is how long your migration takes, and **Z** is the years until a quantum computer can break today's keys. The Mosca timeline in the hero draws this and hatches the exposed years in red. Defaults are 10, 5 and 10; set your own in Advanced mode.

### Per-finding risk and Tier-0

Each finding has a risk value from its severity, raised for assets exposed to harvest-now-decrypt-later when the Mosca inequality is violated. Findings whose path or host contains one of your **Tier-0 patterns** (for example `payment`, `auth`, `vault`) are flagged and raised to maximum risk when High or Critical.

---

## 10. The CBOM

The generated document follows **CycloneDX 1.6** and is validated by the `Check against the CycloneDX 1.6 schema` button (and `POST /api/cbom/validate`) using the library's bundled strict JSON schema.

| Component | Contents |
|---|---|
| `algorithm` (cryptographic asset) | primitive, parameter set (key size), crypto functions, classical and NIST quantum security level, OID, evidence occurrences (location, line, offset, owner) |
| `certificate` | subject, issuer, validity dates, signature algorithm reference, public key reference, expiry properties |
| `related-crypto-material` | the certificate's public key (type, size) |
| `protocol` | TLS version and negotiated cipher suite, supported versions, key-exchange group, hybrid status |
| `library` | detected crypto libraries and embedded OpenSSL versions |

Static findings, active TLS scans and passive network captures are represented as algorithm, TLS protocol or library components. Finding severity, quantum status, remediation target, rationale and source evidence are retained on the corresponding component; every occurrence includes its layer and location, plus line or binary offset when available. Custom properties use the `cryptobom:` prefix, including `severity`, `quantum-status`, `hndl-exposure`, `pqc-target`, `owners` and the overall `quantum-readiness-score`. The scan's default owner is stored as the supplier of the described component.

---

## 11. Remediation: configs, automatic fixes, pull requests

### Hybrid post-quantum TLS settings

Generated for **nginx**, **Apache**, **ingress-nginx** and **Go**. They enable the `X25519MLKEM768` group (X25519 combined with ML-KEM-768) while keeping classical groups so older clients still connect. The terminating server needs **OpenSSL 3.5+** (or Go 1.24+).

### Automatic code fixes

Safe, one-line rewrites, applied only when you open a pull request with *Apply automatic code fixes* ticked:

| Language | Fixes |
|---|---|
| Python | `hashlib.md5/sha1` to `sha256`, `hashes.MD5()/SHA1()` to `SHA256()`, `key_size` 512 to 1536 raised to 3072 |
| Java | `getInstance("MD5"/"SHA-1")` to `"SHA-256"`, `initialize(1024)` raised to 3072, `"TLSv1"`/`"TLSv1.1"` to `"TLSv1.2"` |
| Go | `rsa.GenerateKey(..., 1024)` raised to 3072, `tls.VersionTLS10/11` to `tls.VersionTLS12` |
| Configs | legacy protocols removed from `ssl_protocols`-style lines (never leaving the list empty), weak `genrsa` / `rsa:` / `ssh-keygen -b` sizes raised to 3072 |

Safety rules:

- Before editing a file, the line in the repository is compared with the scanned evidence. If the file changed since the scan, it is **skipped and reported**, never edited.
- Only the matching line is changed.
- Every applied change is listed in the pull request description with a review note (for example "digest grows 16 to 32 bytes: migrate any stored hashes").
- The base branch is never modified.

### Pull request or merge request

On the **Fix** tab choose **GitHub** or **GitLab**, enter the repository (`owner/name` or `group/name`), an optional base branch, and a token.

| Provider | Token needs |
|---|---|
| GitHub | fine-grained token with **Contents: Read and write** and **Pull requests: Read and write** on that repository (or a classic token with the `repo` scope) |
| GitLab | access token with the `api` scope (set the GitLab address for self-hosted servers) |

The server creates a branch, commits the TLS configs, `CRYPTO_REMEDIATION.md` and the code fixes, then opens the pull / merge request. The token is used for that single request and **never stored**; the field is cleared afterwards.

The repository must already contain at least one commit (for example a README).

---

## 12. CI/CD policy gate

`backend/gate.py` fails a build only when a change **adds** forbidden cryptography. Existing code is not blamed.

```bash
python backend/gate.py --base origin/main --fail-on CRITICAL
```

- `--base <ref>`: scan only lines added since that ref (`git diff` against it).
- `--path <dir>`: scan a whole tree instead.
- `--fail-on CRITICAL,HIGH`: severities that fail the build (default `CRITICAL`).
- `--json`: machine-readable output.
- Exit code is `1` on violations, `0` otherwise. Inside GitHub Actions it also prints inline `::error` annotations.

To enable it in a repository, keep `.github/workflows/cryptobom-gate.yml` and `backend/` in the repo. The workflow runs on every pull request:

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install -r backend/requirements.txt
- run: python backend/gate.py --base origin/${{ github.base_ref }} --fail-on CRITICAL
```

---

## 13. History and progress tracking

Every scan is saved automatically to a SQLite database (`backend/data/cryptobom.db`, created on first use and excluded from git). Scans are grouped by project name.

- The **History** tab draws the score over time.
- **Compare** two scans to see risky assets that were **fixed**, risky assets that are **new**, and how many are unchanged. Only non-safe assets count as progress or regressions.
- Scans survive server restarts and can be reopened or deleted.

---

## 14. Ownership

Each finding and certificate gets an owner. Priority:

1. **Your ownership rules** (Advanced mode), one per line as `pattern = owner`, for example `payments/ = Payments Team` or `*.bank.com = Network Ops`.
2. A **`CODEOWNERS` file** found in the scanned repository or archive (root, `.github/` or `docs/`, also under a single top-level folder as in GitHub zips). Standard rules apply: the last matching rule wins, `/dir/` anchors, `*.go` matches by extension.
3. The **default owner**.
4. Otherwise `unassigned`.

Owners appear in the inventory, the owner heat map, the CBOM, and the SARIF and CSV exports.

---

## 15. Command-line tools

| Command | Purpose |
|---|---|
| `python backend/gate.py --base origin/main` | CI gate (section 12) |
| `python backend/sniffer.py --pcap capture.pcap` | passive TLS analysis of a capture file, printed as JSON |
| `python backend/sniffer.py --iface "<name>" --seconds 30` | live passive capture (needs Npcap/libpcap and administrator rights) |
| `python backend/audit.py` | detection audit against the mock multi-service repo |
| `python -m pytest backend/tests -q` | backend test suite |

---

## 16. API reference

Base URL `http://127.0.0.1:8765`. Interactive documentation: `/docs`. Scan endpoints return the full result object (`scan_id`, `summary`, `findings`, `certificates`, `libraries`, `tls`, `warnings`, `cbom`, ...).

| Method and path | Purpose |
|---|---|
| `GET /api/health` | liveness check |
| `GET /api/system` | which capabilities work on this machine |
| `POST /api/scan` | combined scan (multipart): files, code, hosts, repo URL, owners, Tier-0, Mosca years, ignore patterns, size limit, Kubernetes, and more |
| `POST /api/scan/files` | scan uploaded files |
| `POST /api/scan/code` | scan a pasted snippet `{filename, code}` |
| `POST /api/scan/tls` | live TLS scan `{hosts: [...]}` |
| `POST /api/scan/repo` | clone and scan a public repository `{url, ref}` |
| `POST /api/scan/k8s` | scan a cluster through kubectl |
| `POST /api/scan/capture` | live passive capture `{interface, seconds}` |
| `GET /api/capture/interfaces` | list network interfaces |
| `GET /api/scan/{id}` | fetch a saved scan |
| `GET /api/scan/{id}/cbom` | download the CBOM |
| `GET /api/scan/{id}/export?fmt=csv\|sarif` | download findings as CSV or SARIF |
| `POST /api/cbom/validate` | validate a CBOM against CycloneDX 1.6 |
| `POST /api/remediate` | configs, fix list and automatic-fix preview (input: `scan_id`, `findings` or a `cbom`) |
| `POST /api/pr` | open a GitHub pull request or GitLab merge request |
| `POST /api/gate` | evaluate the build gate for a scan |
| `GET /api/gate/workflow` | the GitHub Actions workflow file |
| `GET /api/history/targets` | list projects |
| `GET /api/history?target=NAME` | scans for a project |
| `GET /api/compare?a=ID&b=ID` | compare two scans |
| `DELETE /api/history/{id}` | delete a saved scan |

Example:

```bash
curl -s -X POST http://127.0.0.1:8765/api/scan/code \
  -H "content-type: application/json" \
  -d '{"filename":"a.py","code":"import hashlib\nhashlib.md5(b\"x\")"}'
```

---

## 17. Configuration

All settings are optional environment variables read by the backend.

| Variable | Default | Meaning |
|---|---|---|
| `CRYPTOBOM_DB` | `backend/data/cryptobom.db` | scan history database path |
| `CRYPTOBOM_BLOCK_PRIVATE` | unset | set to `1` to refuse live TLS probes to private, loopback and link-local addresses (recommended when hosting for other people) |
| `CRYPTOBOM_MAX_FILE_MB` | `128` | skip single files larger than this |
| `CRYPTOBOM_MAX_EXPANDED_MB` | `2048` | stop expanding archives after this many MB in total |
| `CRYPTOBOM_GITHUB_API` | `https://api.github.com` | GitHub API base (for GitHub Enterprise or testing) |
| `CRYPTOBOM_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | comma-separated browser origins allowed to call the API |
| `CRYPTOBOM_API_KEY` | unset | if set, mutation API requests require the matching `X-API-Key` header |
| `CRYPTOBOM_RATE_LIMIT` | `0` | optional maximum mutation requests per client per 60-second window; `0` disables limiting |

Frontend: `CRYPTOBOM_API` sets the backend address used by the Vite dev proxy (default `http://127.0.0.1:8765`).

---

## 18. Testing

### Backend tests

```bash
cd backend
python -m pytest tests -q
```

Covers source detection in four languages, configs, certificates, binaries, archives and Docker tars, noise filtering, the scoring and gate logic, ownership, history, passive TLS (synthetic and real captured handshakes), automatic fixes, GitHub and GitLab flows (against local mock servers), the Kubernetes scanner (against a fake `kubectl`), exports, system checks, and the API.

### Detection audit

```bash
python backend/audit.py
```

Scans `audit_fixture/`, a mock multi-service repo (Java, Python, Go, C++, nginx, Dockerfile) with hidden weak ciphers, plus generated binaries, a Docker image tar, a nested zip, a certificate and a live local TLS server, and compares the result with a ground-truth list. It also scans a *safe* service full of decoys (comments, prose, variable names containing "des") to prove there are no false alarms. It exits non-zero on any miss or false positive.

Result at the time of writing: **39 of 39 testable items detected, 0 false positives.** Items the local machine cannot test (for example 3DES when OpenSSL has no 3DES) are reported as "not testable here" and are not counted.

### Browser end-to-end test

```bash
cd e2e
npm install
./run_all.sh        # Linux: starts everything, runs 19 steps, stops everything
```

Drives the real UI in headless Chrome against the real backend: Simple and Advanced modes, scans with files, a capture and live TLS, filters, the detail drawer, exports, GitHub and GitLab pull requests (against a mock API), CBOM validation, history compare, mobile layout, keyboard use, reduced motion and the server-offline banner. On Windows or macOS, set `CHROME_PATH` to your Chrome and follow `e2e/README.md`.

---

## 19. Security and privacy

- **Scan only what you are allowed to test.** Live TLS probing of legacy versions and weak ciphers looks like reconnaissance. Use it on your own systems or with permission.
- **Tokens are never stored.** GitHub and GitLab tokens are used for one request, held only in memory, and cleared from the form afterwards.
- **Private keys are never read from clusters.** The Kubernetes scanner reads `tls.crt` only. Private keys committed to a *scanned repository* are detected and reported, but their contents are not stored.
- **Uploaded files are processed in memory** and not kept. Findings, evidence lines and the CBOM are saved to the local history database; delete scans from the History tab.
- **Archive handling is defensive:** path-traversal entries are skipped, nesting depth and total expanded size are limited.
- **Repository URLs** must be plain `https` git URLs; commands run without a shell.
- **CSV export** neutralises spreadsheet formula injection.
- **Hosting for others:** set `CRYPTOBOM_BLOCK_PRIVATE=1`, `CRYPTOBOM_API_KEY` and `CRYPTOBOM_RATE_LIMIT`, configure `CRYPTOBOM_CORS_ORIGINS`, restrict network access, and serve the API over HTTPS. The server has no user accounts or multi-tenancy.

---

## 20. Known limitations

- **Language coverage varies.** Rust Tree-sitter parses Python, Java, Go, C, C++ and Rust source. JavaScript, TypeScript, C#, Ruby, PHP, Kotlin, Swift and Scala use lexical matching. The Go TLS parser falls back to Python/Scapy if its binary is unavailable or fails.
- **Live packet capture** needs Npcap or libpcap and administrator rights. It was not run for real in development; `.pcap` file analysis is fully tested.
- **Hybrid post-quantum detection on live hosts** needs an OpenSSL 3.5+ command-line tool on the machine running the server. Otherwise it is reported as *Unknown*. Passive capture does not have this limit.
- **Binary scanning** matches known constants, OIDs and symbol names. Obfuscated, heavily customised or hardware crypto can be missed. It does not parse the internal structure of ELF/PE files.
- **Detection is heuristic.** Test fixtures and comments can still contain algorithm names. Review findings before acting; the detail drawer shows the evidence.
- **Auto-fixes are deliberately limited** to safe one-line rewrites. Changing an algorithm can change data formats (for example stored hashes), so they are listed in the pull request for review and never applied silently.
- **GitLab and Kubernetes support** were verified against mock servers and a fake `kubectl`, not a real GitLab instance or cluster.
- **No user accounts or multi-tenancy.** History is a local file.
- **Large scans:** a very large repository can take minutes and substantial memory. Use ignore patterns and size limits.

---

## 21. Troubleshooting

| Problem | Cause and fix |
|---|---|
| `cd backend` says the path does not exist | The zip extracted into an extra nested folder. Run `dir` (or `ls`) and `cd` into the folder that directly contains `backend` and `frontend`. |
| `uvicorn` error `[winerror 10013] ... forbidden by its access permissions` | Port 8000 is blocked or reserved on this Windows machine. Use `--port 8765` (the default in this README) and keep `CRYPTOBOM_API` consistent. |
| Page shows **Server offline** | Start the backend: `uvicorn main:app --host 127.0.0.1 --port 8765`. The banner shows the exact command. |
| PowerShell refuses `Activate.ps1` | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once. |
| `ModuleNotFoundError` when starting | The virtual environment is not active or dependencies are missing. Activate `.venv` and run `pip install -r requirements.txt`. |
| Scan finds thousands of items in `node_modules` | Third-party folders are skipped by default. If you enabled *Include third-party dependency folders*, turn it off or add ignore patterns. |
| Score is much lower than expected | Open the Inventory, filter by the *Source* layer and *Critical*, and check whether the findings are in your code or in test or vendored files. |
| Pull request error `403 Resource not accessible by personal access token` | The token lacks write access. Edit it: **Contents: Read and write** and **Pull requests: Read and write**, with the repository selected, then Update. |
| Pull request error `404` | Wrong `owner/name`, or the token has no access to that repository. A repository name can end in a dot; copy it exactly. |
| Pull request error `401` | Token mistyped or expired. |
| Pull request fails on an empty repository | Create at least one commit first (for example tick *Add a README file* when creating it). |
| Hybrid status shows **Unknown (needs OpenSSL 3.5+)** | Install OpenSSL 3.5 or newer so it is on `PATH`, or analyse a `.pcap` capture instead. |
| Live capture fails | Install Npcap (Windows) or libpcap, and start the terminal or VS Code as administrator (Linux: `sudo`). The **System status** panel shows what is missing. |
| Kubernetes scan says `kubectl was not found` | Install kubectl and confirm `kubectl get pods -A` works in the same terminal. |
| The Copy settings button does nothing | Your browser blocked clipboard access; select the text and copy it manually. |
| Scan fails with a network error on a host | The host is unreachable, blocks the connection, or has no HTTPS. See **Scan notes** on the Results page for the exact reason. |

---

## 22. Coverage of the project brief

The project follows the *CryptoBOM-Guard* brief (post-quantum readiness and cryptographic governance).

| Brief item | Status |
|---|---|
| Multi-layer crypto scanner: source ASTs (Python, Java, Go, C++) | Done (Rust Tree-sitter parser for Python, Java, Go, C/C++ and Rust) |
| Compiled binaries and container image layers | Done (constants, OIDs, symbols; Docker tars with nested layers) |
| Passive TLS fingerprinter | Done for `.pcap` files and live capture; live capture needs Npcap/libpcap and admin rights |
| Cipher suites, key lengths, certificate chains | Done (active handshakes and passive parsing) |
| CycloneDX CBOM Engine: normalize all static and network findings into the official CycloneDX CBOM JSON schema | Done (CycloneDX 1.6, strict validation, complete occurrence evidence) |
| Crypto-agility dashboard (React and D3) | Done |
| Tier-0 mapping and remediation progress tracking | Done (Tier-0 patterns, History tab) |
| Quantum risk scoring and HNDL exposure | Done (readiness score, Mosca inequality) |
| Auto-remediation bot opening pull requests with hybrid PQC TLS configs | Done for GitHub and GitLab, plus verified automatic code fixes |
| CI/CD policy gate | Done (CLI and GitHub Actions workflow) |
| Discovery audit with full detection on a mock repo | Done: `audit.py`, 39/39 on the fixture |
| Per-asset owners in the CBOM | Done (rules, CODEOWNERS, default owner) |
| Kubernetes clusters | Done through kubectl (read-only) |
| Rust Tree-sitter source scanner | Done for Python, Java, Go, C/C++ and Rust; other listed languages use lexical matching |
| Go/libpcap passive TLS sniffer | Done: Go/gopacket handles PCAP/PCAPNG and live capture when built with libpcap; Python/Scapy fallback |

---

## 23. Publishing this project to GitHub

```bash
cd CryptoBOM-Guard-Web
git init
git add .
git commit -m "Initial commit: CryptoBOM-Guard"
git branch -M main
git remote add origin https://github.com/<your-user>/CryptoBOM-Guard-Web.git
git push -u origin main
```

The included `.gitignore` already excludes `node_modules`, `dist`, virtual environments, caches and the history database (`backend/data`). Before publishing:

1. The project is MIT licensed; keep the `LICENSE` file when redistributing.
2. Check that no tokens or private keys are in your files. The scanner will flag committed private keys, but it cannot recall a leaked secret.
3. Keep `.github/workflows/cryptobom-gate.yml` and `backend/` together if you want the CI gate to run in the repository.
4. After pushing, open a test pull request that adds `hashlib.md5(...)` to a Python file and confirm the **CryptoBOM Policy Gate** check fails, then passes once you switch to `sha256`.

---

## 24. Roadmap

Ideas for future work:

- Verification on a real GitLab server, a real cluster and live packet capture.
- Scheduled scans and trend alerts.
- User accounts and multi-tenant history.
- Registry image scanning without `docker pull`.
- More automatic fixes (C/C++, JavaScript, more patterns).
- ELF, PE and Mach-O structure parsing for deeper binary analysis.
- Cloud key-management inventories (KMS, certificate managers).

---

## 25. Glossary

| Term | Meaning |
|---|---|
| **CBOM** | Cryptographic Bill of Materials: a standard list of every cryptographic asset in a system, like an ingredients list for security. |
| **CycloneDX** | An OWASP standard format for bills of materials. Version 1.6 includes cryptographic assets. |
| **PQC** | Post-quantum cryptography: algorithms designed to resist quantum computers. |
| **ML-KEM** | The NIST post-quantum key-establishment standard (FIPS 203), formerly Kyber. |
| **ML-DSA** | The NIST post-quantum signature standard (FIPS 204), formerly Dilithium. |
| **Hybrid key exchange** | Combining a classical algorithm (X25519) with a post-quantum one (ML-KEM-768), so security holds if either survives. Named `X25519MLKEM768` in TLS. |
| **HNDL** | Harvest Now, Decrypt Later: recording encrypted data today to decrypt it once quantum computers exist. |
| **Mosca inequality** | If (years data must stay secret + years to migrate) is greater than (years until a quantum computer), the data is at risk. |
| **CRQC** | Cryptographically relevant quantum computer: one able to break today's public-key cryptography. |
| **Shor's algorithm** | The quantum algorithm that breaks RSA, DH and elliptic curves. |
| **Grover's algorithm** | A quantum speed-up that halves the effective strength of symmetric keys (so AES-128 is weaker, AES-256 is fine). |
| **TLS** | The protocol behind `https://`. |
| **OID** | Object identifier: a numeric ID for an algorithm inside certificates and binaries. |
| **Tier-0 asset** | A most-critical system whose compromise would be severe (payments, identity, secrets). |
| **SARIF** | A standard format for static-analysis results, understood by GitHub and GitLab code scanning. |
| **Passive capture** | Observing real network traffic instead of connecting to a server yourself. |
| **Guilloche** | The fine interlaced line patterns on banknotes and certificates; the visual basis of the seal graphic. |

---

## 26. License

CryptoBOM-Guard is licensed under the MIT License. See [LICENSE](LICENSE).

---

*Built to help organisations find, measure and remove cryptography that will not survive the quantum transition.*
