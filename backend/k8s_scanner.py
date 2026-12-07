"""Kubernetes scanner (read-only, via kubectl and your kubeconfig):
 * Ingress annotations and TLS-related ConfigMaps  -> TLS protocol / cipher policy findings
 * kubernetes.io/tls Secrets                       -> certificate inventory (ONLY tls.crt is read; tls.key is discarded unread)
 * pod images                                      -> image inventory, optional `docker save` + deep scan
 * ingress hosts                                   -> returned so the caller can run live TLS handshakes against them"""
import base64, json, os, re, shutil, subprocess, tempfile
from scanner_engine import _scan_text_config, _scan_pem, scan_bytes

SAFE = re.compile(r"^[\w.\-:/@]+$")
TLS_KEY = re.compile(r"ssl|tls|cipher|protocol|curve|ecdh", re.I)


def _kubectl(args, context=None, timeout=90):
    exe = shutil.which("kubectl")
    if not exe: raise RuntimeError("kubectl was not found on PATH. Install it and make sure `kubectl get pods -A` works.")
    cmd = [exe] + (["--context", context] if context else []) + args + ["-o", "json"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode: raise RuntimeError(f"kubectl {' '.join(args[:2])} failed: {r.stderr.strip()[:300]}")
    return json.loads(r.stdout or "{}").get("items", [])


def scan_cluster(ctx, context=None, namespace=None, scan_images=False, max_images=10):
    for v in (context, namespace):
        if v and not SAFE.match(v): raise ValueError(f"invalid kubernetes name: {v!r}")
    ns = ["-n", namespace] if namespace else ["-A"]
    info = {"context": context, "namespace": namespace or "all", "ingresses": 0, "tls_secrets": 0, "configmaps": 0, "images": [], "hosts": [], "image_scan": []}
    hosts = set()
    for ing in _kubectl(["get", "ingress"] + ns, context):
        info["ingresses"] += 1
        md = ing["metadata"]; base = f"k8s:ingress/{md.get('namespace', '-')}/{md['name']}"
        for k, v in (md.get("annotations") or {}).items():
            if TLS_KEY.search(k): _scan_text_config(ctx, base, f"{k.split('/')[-1]}: {v}")
        for rule in ing.get("spec", {}).get("rules", []) or []:
            if rule.get("host") and "*" not in rule["host"]: hosts.add(rule["host"])
        for t in ing.get("spec", {}).get("tls", []) or []:
            hosts.update(h for h in t.get("hosts", []) or [] if "*" not in h)
    for sec in _kubectl(["get", "secrets", "--field-selector", "type=kubernetes.io/tls"] + ns, context):
        crt = (sec.get("data") or {}).pop("tls.crt", None)
        sec.pop("data", None)                                    # tls.key is dropped here, never decoded or stored
        if not crt: continue
        info["tls_secrets"] += 1
        md = sec["metadata"]
        try: _scan_pem(ctx, f"k8s:secret/{md.get('namespace', '-')}/{md['name']}", base64.b64decode(crt).decode("utf-8", "replace"), layer="tls")
        except Exception as e: ctx.warnings.append(f"k8s secret {md['name']}: {e}")
    for cm in _kubectl(["get", "configmaps"] + ns, context):
        md = cm["metadata"]
        for k, v in (cm.get("data") or {}).items():
            if TLS_KEY.search(k) and len(v) < 20000:
                info["configmaps"] += 1
                _scan_text_config(ctx, f"k8s:configmap/{md.get('namespace', '-')}/{md['name']}/{k}", f"{k}: {v}")
    images = set()
    for pod in _kubectl(["get", "pods"] + ns, context):
        for c in (pod["spec"].get("containers", []) + pod["spec"].get("initContainers", [])): images.add(c["image"])
    info["images"] = sorted(images)
    if scan_images:
        docker = shutil.which("docker")
        if not docker: ctx.warnings.append("scan_images requested but docker is not installed; image inventory only")
        else:
            for img in info["images"][:max_images]:
                if not SAFE.match(img): continue
                tmp = tempfile.mkdtemp(prefix="cbg-img-")
                try:
                    subprocess.run([docker, "pull", "-q", img], capture_output=True, timeout=600, check=True)
                    tar = os.path.join(tmp, "image.tar")
                    subprocess.run([docker, "save", "-o", tar, img], capture_output=True, timeout=600, check=True)
                    with open(tar, "rb") as fh: scan_bytes(ctx, f"image:{img}", fh.read())
                    info["image_scan"].append(img)
                except Exception as e:
                    ctx.warnings.append(f"image {img}: {type(e).__name__} {str(e)[:120]}")
                finally: shutil.rmtree(tmp, ignore_errors=True)
            if len(info["images"]) > max_images: ctx.warnings.append(f"only the first {max_images} of {len(info['images'])} images were deep-scanned")
    info["hosts"] = sorted(hosts)
    return info
