"""Tiny in-process imitation of the GitHub and GitLab REST endpoints used by remediator.py (for tests only)."""
import base64, json, re, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse, parse_qs


class Mock:
    def __init__(self, files):
        self.branches = {"main": dict(files)}; self.prs = []; self.commits = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                b = json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def _body(self):
                n = int(self.headers.get("Content-Length") or 0); return json.loads(self.rfile.read(n) or b"{}")
            def do_GET(self): self.route("GET", None)
            def do_POST(self): self.route("POST", self._body())
            def do_PUT(self): self.route("PUT", self._body())
            def route(self, m, body):
                u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}; p = unquote(u.path)
                if "Authorization" not in self.headers and "PRIVATE-TOKEN" not in self.headers: return self._send(401, {"message": "no token"})
                g = re.match(r"^/repos/[^/]+/[^/]+(.*)$", p)
                if g:                                                                   # ---- GitHub
                    r = g.group(1)
                    if m == "GET" and r == "": return self._send(200, {"default_branch": "main"})
                    if m == "GET" and r.startswith("/git/ref/heads/"): return self._send(200, {"object": {"sha": "abc123"}})
                    if m == "POST" and r == "/git/refs":
                        outer.branches[body["ref"].replace("refs/heads/", "")] = dict(outer.branches["main"]); return self._send(201, {})
                    if r.startswith("/contents/"):
                        path, br = r[len("/contents/"):], outer.branches.get(q.get("ref", "main"), {})
                        if m == "GET":
                            return self._send(200, {"content": base64.b64encode(br[path].encode()).decode(), "sha": "s-" + path}) if path in br else self._send(404, {"message": "Not Found"})
                        if m == "PUT":
                            if path in outer.branches[body["branch"]] and body.get("sha") != "s-" + path: return self._send(422, {"message": "sha required"})
                            outer.branches[body["branch"]][path] = base64.b64decode(body["content"]).decode(); return self._send(201, {})
                    if m == "POST" and r == "/pulls":
                        outer.prs.append(body); return self._send(201, {"html_url": "https://github.example/pull/7", "number": 7})
                g = re.match(r"^/api/v4/projects/[^/]+(.*)$", u.path)          # raw path: project id is %2F-encoded
                if g:                                                                   # ---- GitLab
                    r = g.group(1)
                    if m == "GET" and r == "": return self._send(200, {"default_branch": "main"})
                    if r.startswith("/repository/files/") and m == "GET":
                        path = unquote(r[len("/repository/files/"):]); br = outer.branches.get(q.get("ref", "main"), {})
                        return self._send(200, {"content": base64.b64encode(br[path].encode()).decode()}) if path in br else self._send(404, {"message": "404 File Not Found"})
                    if m == "POST" and r == "/repository/branches":
                        outer.branches[q["branch"]] = dict(outer.branches[q["ref"]]); return self._send(201, {})
                    if m == "POST" and r == "/repository/commits":
                        outer.commits.append(body)
                        for a in body["actions"]:
                            if a["action"] == "update" and a["file_path"] not in outer.branches[body["branch"]]: return self._send(400, {"message": "update of missing file"})
                            outer.branches[body["branch"]][a["file_path"]] = a["content"]
                        return self._send(201, {})
                    if m == "POST" and r == "/merge_requests":
                        outer.prs.append(body); return self._send(201, {"web_url": "https://gitlab.example/mr/3", "iid": 3})
                self._send(404, {"message": f"unmocked {m} {p}"})
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H); self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self): self.srv.shutdown()
