"""CryptoBOM-Guard FastAPI server.  Run: uvicorn main:app --port 8000"""
import datetime as dt, json, os, uuid
import threading
import time
from collections import OrderedDict
from typing import List, Optional
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.requests import Request
from pydantic import BaseModel, Field
from scanner_engine import perform_scan
from rules import mark_tier0, summarize, gate_evaluate
from cbom_builder import build_cbom, validate_cbom, findings_from_cbom
import history
from remediator import remediate, create_github_pr, create_gitlab_mr

app = FastAPI(title="CryptoBOM-Guard", version="1.0.0")
cors_origins = [x.strip() for x in os.environ.get("CRYPTOBOM_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=cors_origins,
                   allow_methods=["*"], allow_headers=["*"])

_RATE_WINDOW = 60
_RATE_LIMIT = max(0, int(os.environ.get("CRYPTOBOM_RATE_LIMIT", "0") or 0))
_RATE_BUCKETS = {}
_RATE_LOCK = threading.Lock()
_API_KEY = os.environ.get("CRYPTOBOM_API_KEY", "").strip()


@app.middleware("http")
async def protect_mutations(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/"):
        if _API_KEY and request.headers.get("x-api-key") != _API_KEY:
            return JSONResponse(status_code=401, content={"detail": "missing or invalid X-API-Key"})
        if _RATE_LIMIT:
            now = time.monotonic()
            key = request.client.host if request.client else "unknown"
            with _RATE_LOCK:
                bucket = _RATE_BUCKETS.setdefault(key, [])
                bucket[:] = [stamp for stamp in bucket if now - stamp < _RATE_WINDOW]
                if len(bucket) >= _RATE_LIMIT:
                    return JSONResponse(status_code=429, content={"detail": "rate limit exceeded; try again later"})
                bucket.append(now)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
SCANS: "OrderedDict[str, dict]" = OrderedDict()
GATE_YAML = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows", "cryptobom-gate.yml")


class Opts(BaseModel):
    owner: str = ""
    target_name: str = "scan-target"
    tier0: List[str] = Field(default_factory=list)
    retention_years: int = 10
    migration_years: int = 5
    crqc_years: int = 10
    ownership_rules: str = ""
    include_deps: bool = False
    ignore_globs: str = ""
    max_file_mb: Optional[int] = None


def finalize(raw, o: Opts):
    findings = mark_tier0(raw["findings"], o.tier0)
    result = {"scan_id": uuid.uuid4().hex[:12], "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
              "target": o.target_name, "owner": o.owner, "options": o.model_dump(),
              "summary": summarize(findings, o.retention_years, o.migration_years, o.crqc_years), "findings": findings,
              "certificates": raw["certificates"], "libraries": raw["libraries"], "tls": raw["tls"],
              "warnings": raw["warnings"], "files_scanned": raw["files_scanned"], "files_ignored": raw.get("files_ignored", 0),
              "codeowners_found": raw.get("codeowners_found", False), "k8s": raw.get("k8s"), "capture": raw.get("capture")}
    result["cbom"] = build_cbom(result, o.target_name, o.owner or None)
    try: history.save(result)
    except Exception as e: result["warnings"].append(f"history not saved: {e}")
    SCANS[result["scan_id"]] = result
    while len(SCANS) > 50: SCANS.popitem(last=False)
    return result


def run(**kw):
    o = kw.pop("opts")
    try:
        raw = perform_scan(include_deps=o.include_deps, ignore_globs=o.ignore_globs, max_file_mb=o.max_file_mb, ownership_rules=o.ownership_rules, default_owner=o.owner, **kw)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))
    return finalize(raw, o)


def _split(s): return [x.strip() for x in s.replace("\n", ",").split(",") if x.strip()]


@app.get("/api/health")
def health(): return {"status": "ok"}


@app.post("/api/scan")
def scan_all(files: Optional[List[UploadFile]] = File(None), code: str = Form(""), filename: str = Form("snippet.py"),
             hosts: str = Form(""), repo_url: str = Form(""), repo_ref: str = Form(""), owner: str = Form(""),
             target_name: str = Form("scan-target"), tier0: str = Form(""), retention_years: int = Form(10),
             migration_years: int = Form(5), crqc_years: int = Form(10), ownership_rules: str = Form(""),
             include_deps: bool = Form(False), k8s: bool = Form(False), k8s_context: str = Form(""), k8s_namespace: str = Form(""),
             k8s_hosts: bool = Form(True), k8s_images: bool = Form(False), ignore_globs: str = Form(""),
             max_file_mb: Optional[int] = Form(None)):
    """Combined scan used by the UI: files + pasted code + live TLS hosts + git repo in one request."""
    uploads = [(f.filename, f.file.read()) for f in (files or []) if f.filename]
    host_list = _split(hosts)
    if not (uploads or code.strip() or host_list or repo_url.strip() or k8s):
        raise HTTPException(400, "Provide at least one of: files, code, hosts, repo_url, kubernetes")
    kube = {"context": k8s_context.strip() or None, "namespace": k8s_namespace.strip() or None, "scan_hosts": k8s_hosts, "scan_images": k8s_images} if k8s else None
    return run(files=uploads, code=code or None, filename=filename, hosts=host_list, repo_url=repo_url.strip() or None,
               repo_ref=repo_ref.strip() or None, k8s=kube,
               opts=Opts(owner=owner, target_name=target_name, tier0=_split(tier0), retention_years=retention_years,
                         migration_years=migration_years, crqc_years=crqc_years, ownership_rules=ownership_rules, include_deps=include_deps,
                         ignore_globs=ignore_globs, max_file_mb=max_file_mb))


@app.post("/api/scan/files")
def scan_files(files: List[UploadFile] = File(...), owner: str = Form(""), tier0: str = Form("")):
    return run(files=[(f.filename, f.file.read()) for f in files], opts=Opts(owner=owner, tier0=_split(tier0)))


class CodeReq(BaseModel):
    filename: str = "snippet.py"
    code: str
    owner: str = ""


@app.post("/api/scan/code")
def scan_code(r: CodeReq): return run(code=r.code, filename=r.filename, opts=Opts(owner=r.owner))


class TlsReq(BaseModel):
    hosts: List[str]
    owner: str = ""
    tier0: List[str] = Field(default_factory=list)


@app.post("/api/scan/tls")
def scan_tls(r: TlsReq): return run(hosts=r.hosts, opts=Opts(owner=r.owner, tier0=r.tier0))


class RepoReq(BaseModel):
    url: str
    ref: Optional[str] = None
    owner: str = ""


@app.post("/api/scan/repo")
def scan_repo(r: RepoReq): return run(repo_url=r.url, repo_ref=r.ref, opts=Opts(owner=r.owner, target_name=r.url.rstrip("/").split("/")[-1]))


def _scan(scan_id):
    r = SCANS.get(scan_id) or history.get(scan_id)
    if not r: raise HTTPException(404, "unknown scan_id")
    return r


class K8sReq(BaseModel):
    context: Optional[str] = None
    namespace: Optional[str] = None
    scan_hosts: bool = True
    scan_images: bool = False
    owner: str = ""
    ownership_rules: str = ""


@app.post("/api/scan/k8s")
def scan_k8s(r: K8sReq):
    """Read-only scan of a cluster through kubectl (uses your kubeconfig)."""
    return run(k8s={"context": r.context, "namespace": r.namespace, "scan_hosts": r.scan_hosts, "scan_images": r.scan_images},
               opts=Opts(owner=r.owner, target_name=f"k8s:{r.context or 'current'}", ownership_rules=r.ownership_rules))


class CaptureReq(BaseModel):
    interface: Optional[str] = None
    seconds: int = 20
    owner: str = ""
    target_name: str = "passive-capture"


@app.post("/api/scan/capture")
def scan_capture(r: CaptureReq):
    """Passive TLS fingerprinting of live traffic (needs libpcap/Npcap and admin/root rights)."""
    return run(capture={"interface": r.interface, "seconds": r.seconds}, opts=Opts(owner=r.owner, target_name=r.target_name))


@app.get("/api/capture/interfaces")
def capture_interfaces():
    import sniffer
    try: return sniffer.list_interfaces()
    except Exception as e: raise HTTPException(400, f"cannot list interfaces: {e}")


@app.get("/api/history/targets")
def history_targets(): return history.targets()


@app.get("/api/history")
def history_list(target: Optional[str] = None): return history.list_scans(target)


@app.delete("/api/history/{scan_id}")
def history_delete(scan_id: str):
    SCANS.pop(scan_id, None)
    if not history.delete(scan_id): raise HTTPException(404, "unknown scan_id")
    return {"deleted": scan_id}


@app.get("/api/compare")
def compare(a: str, b: str):
    r = history.compare(a, b)
    if not r: raise HTTPException(404, "unknown scan id")
    return r


@app.get("/api/scan/{scan_id}")
def get_scan(scan_id: str): return _scan(scan_id)


@app.get("/api/system")
def system():
    import system_check
    return system_check.checks()


@app.get("/api/scan/{scan_id}/export")
def export(scan_id: str, fmt: str = "csv"):
    import exporters
    r = _scan(scan_id)
    if fmt == "csv":
        return Response(exporters.to_csv(r), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=findings.csv"})
    if fmt == "sarif":
        return Response(json.dumps(exporters.to_sarif(r), indent=2), media_type="application/sarif+json", headers={"Content-Disposition": "attachment; filename=cryptobom.sarif"})
    raise HTTPException(400, "fmt must be csv or sarif")


@app.get("/api/scan/{scan_id}/cbom")
def download_cbom(scan_id: str):
    return Response(json.dumps(_scan(scan_id)["cbom"], indent=2), media_type="application/vnd.cyclonedx+json",
                    headers={"Content-Disposition": "attachment; filename=cbom.json"})


class FindingsReq(BaseModel):
    scan_id: Optional[str] = None
    findings: Optional[list] = None
    cbom: Optional[dict] = None


def _findings(r: FindingsReq):
    if r.scan_id:
        return _scan(r.scan_id)["findings"]
    if r.findings is not None: return r.findings
    if r.cbom: return findings_from_cbom(r.cbom)
    raise HTTPException(400, "provide scan_id, findings or cbom")


@app.post("/api/remediate")
def api_remediate(r: FindingsReq): return remediate(_findings(r))


class PrReq(FindingsReq):
    repo: str
    token: str
    base: Optional[str] = None
    provider: str = "github"                  # github | gitlab
    gitlab_url: str = "https://gitlab.com"
    apply_fixes: bool = False                 # also rewrite vulnerable lines in the repository files


@app.post("/api/pr")
def api_pr(r: PrReq):
    """Opens a REAL pull/merge request. The token is used for this request only and is never stored."""
    findings = _findings(r)
    plan = remediate(findings)
    try:
        if r.provider == "gitlab":
            return create_gitlab_mr(r.repo, r.token, plan["pr"], r.base, findings, r.apply_fixes, r.gitlab_url)
        return create_github_pr(r.repo, r.token, plan["pr"], r.base, findings, r.apply_fixes)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))
    except Exception as e:                    # network errors etc.
        raise HTTPException(502, f"{type(e).__name__}: {e}")


class GateReq(FindingsReq):
    fail_on: List[str] = Field(default_factory=lambda: ["CRITICAL"])


@app.post("/api/gate")
def api_gate(r: GateReq): return gate_evaluate(_findings(r), r.fail_on)


@app.get("/api/gate/workflow", response_class=PlainTextResponse)
def gate_workflow(): return open(GATE_YAML).read()


class ValReq(BaseModel):
    cbom: dict


@app.post("/api/cbom/validate")
def api_validate(r: ValReq): return validate_cbom(r.cbom)


FRONTEND_DIST = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend", "dist"))
if os.path.isdir(FRONTEND_DIST):
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
