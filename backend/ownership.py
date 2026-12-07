"""Per-asset ownership: user rules (highest priority) > repo CODEOWNERS > scan-level default owner."""
import fnmatch, re


def rel_path(location, layer="source"):
    """Strip scan prefixes so 'repo:src/a.py' and 'x.zip!/src/a.py' both become 'src/a.py'."""
    p = location
    if layer == "tls":
        return p
    if "!/" in p:
        p = p.rsplit("!/", 1)[1]
    else:
        m = re.match(r"^([^/:\\]{2,}):(.+)$", p)
        if m and not m.group(1).startswith("k8s"):
            p = m.group(2)
    return p.lstrip("/")


def _glob_to_rx(pat):
    out, i = "", 0
    while i < len(pat):
        c = pat[i]
        if pat[i:i + 3] == "**/": out += "(?:.*/)?"; i += 3; continue
        if pat[i:i + 2] == "**": out += ".*"; i += 2; continue
        out += "[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c)
        i += 1
    return out


def compile_pattern(pattern):
    dir_only = pattern.endswith("/")
    pat = pattern.strip("/")
    if not pat or pat == "*":
        return re.compile(r".*")
    anchored = pattern.startswith("/") or "/" in pat
    body = _glob_to_rx(pat)
    head = "^" if anchored else r"^(?:.*/)?"
    tail = r"/.*$" if dir_only else r"(?:/.*)?$"
    return re.compile(head + body + tail)


def parse_rules(text, sep_equals=False):
    """CODEOWNERS ('pattern @owner ...') or user rules ('pattern = owner')."""
    rules = []
    for ln in (text or "").splitlines():
        ln = ln.split(" #")[0].strip()
        if not ln or ln.startswith("#"): continue
        if sep_equals and "=" in ln:
            pat, owner = [x.strip() for x in ln.split("=", 1)]
            owners = [owner]
        else:
            parts = ln.split()
            if len(parts) < 2: continue
            pat, owners = parts[0], parts[1:]
        if pat and owners: rules.append((pat, compile_pattern(pat), owners))
    return rules


def _match(rules, path):
    hit = None
    for pat, rx, owners in rules:                  # last matching rule wins
        if rx.match(path): hit = owners
    return hit


def owner_of(location, layer, user_rules, code_rules, default, prefix=""):
    if layer == "tls":
        host = location.split(":")[0]
        for pat, _, owners in reversed(user_rules):
            if fnmatch.fnmatch(host, pat) or pat.strip("*/") in host: return ", ".join(owners)
        return default or "unassigned"
    path = rel_path(location, layer)
    rpath = path[len(prefix):] if prefix and path.startswith(prefix) else path      # CODEOWNERS patterns are relative to the repo root
    return ", ".join(_match(user_rules, path) or _match(user_rules, rpath) or _match(code_rules, rpath) or [default or "unassigned"])


def assign_owners(findings, certificates, user_rules_text, codeowners_text, default_owner="", prefix=""):
    user = parse_rules(user_rules_text, sep_equals=True)
    code = parse_rules(codeowners_text)
    cache = {}
    for item in list(findings) + list(certificates):
        k = (item["location"], item["layer"])
        if k not in cache: cache[k] = owner_of(item["location"], item["layer"], user, code, default_owner, prefix)
        item["owner"] = cache[k]
    return findings


CODEOWNERS_PATHS = {"CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"}
