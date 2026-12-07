import base64, json, os, stat, sys, textwrap
sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
import test_scanner as ts
from cryptography.hazmat.primitives import serialization
from scanner_engine import perform_scan


@pytest.fixture
def fake_kubectl(tmp_path, monkeypatch):
    key, cert = ts.make_cert(1024)
    b64 = lambda b: base64.b64encode(b).decode()
    data = {
        "ingress": {"items": [{"metadata": {"namespace": "shop", "name": "web", "annotations": {
            "nginx.ingress.kubernetes.io/ssl-protocols": "TLSv1 TLSv1.2", "kubernetes.io/ingress.class": "nginx"}},
            "spec": {"rules": [{"host": "shop.example.test"}, {"host": "*.wild.test"}], "tls": [{"hosts": ["pay.example.test"]}]}}]},
        "secrets": {"items": [{"metadata": {"namespace": "shop", "name": "web-tls"}, "data": {
            "tls.crt": b64(cert.public_bytes(serialization.Encoding.PEM)), "tls.key": b64(b"SECRET-KEY-MUST-NEVER-BE-READ")}}]},
        "configmaps": {"items": [{"metadata": {"namespace": "ingress-nginx", "name": "ingress-nginx-controller"},
                                  "data": {"ssl-ciphers": "HIGH:RC4-SHA", "proxy-body-size": "10m"}}]},
        "pods": {"items": [{"spec": {"containers": [{"image": "nginx:1.25"}, {"image": "redis:7"}], "initContainers": [{"image": "nginx:1.25"}]}}]},
    }
    python_script = tmp_path / "kubectl.py"
    python_script.write_text("import json, sys\nD=" + repr(data) + "\n"
                             "a=sys.argv[1:]\nif '--context' in a: i=a.index('--context'); del a[i:i+2]\n"
                             "if a[0]=='get' and a[1] in ('ingress','secrets','configmaps','pods'): print(json.dumps(D[a[1]]))\n"
                             "else: sys.exit('unexpected: '+' '.join(a))\n")

    if os.name == "nt":
        script = tmp_path / "kubectl.bat"
        script.write_text(f'@"{sys.executable}" "{python_script}" %*\n')
        monkeypatch.setenv("PATHEXT", ".BAT;.EXE;.CMD")
    else:
        script = tmp_path / "kubectl"
        script.write_text("#!" + sys.executable + "\n" + python_script.read_text())
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])


def test_cluster_scan(fake_kubectl):
    r = perform_scan(k8s={"context": "prod", "namespace": None, "scan_hosts": False})
    by = {(f["location"], f["algorithm"]): f for f in r["findings"]}
    assert ("k8s:ingress/shop/web", "TLSv1.0") in by and by[("k8s:ingress/shop/web", "TLSv1.0")]["severity"] == "CRITICAL"
    assert ("k8s:configmap/ingress-nginx/ingress-nginx-controller/ssl-ciphers", "RC4") in by
    assert ("k8s:secret/shop/web-tls", "RSA-1024") in by and by[("k8s:secret/shop/web-tls", "RSA-1024")]["layer"] == "tls"
    assert not any("SECRET-KEY" in json.dumps(f) for f in r["findings"]), "private key must never be read"
    k = r["k8s"]
    assert k["ingresses"] == 1 and k["tls_secrets"] == 1 and k["images"] == ["nginx:1.25", "redis:7"]
    assert k["hosts"] == ["pay.example.test", "shop.example.test"]            # wildcard excluded, duplicates merged
    assert len(r["certificates"]) == 1


def test_bad_names_and_missing_kubectl(monkeypatch):
    with pytest.raises(ValueError): perform_scan(k8s={"context": "x; rm -rf /"})
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(RuntimeError, match="kubectl was not found"): perform_scan(k8s={})
