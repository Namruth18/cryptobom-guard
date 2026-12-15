"""CycloneDX 1.6 CBOM generation, schema validation and quantum-risk packaging."""
import datetime as dt, hashlib, json, re, uuid
from rules import classify, SEVERITIES

TOOL_VERSION = "1.0.0"
FUNCS = {"hash": ["digest"], "block-cipher": ["encrypt", "decrypt"], "stream-cipher": ["encrypt", "decrypt"],
         "mac": ["tag"], "signature": ["sign", "verify"], "key-agree": ["keyderive"], "kem": ["encapsulate", "decapsulate"],
         "pke": ["encrypt", "decrypt"]}


def _slug(s): return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
def _h(*p): return hashlib.sha1("|".join(map(str, p)).encode()).hexdigest()[:10]


def _algo_component(f):
    name = f["algorithm"]
    ap = {"primitive": f["primitive"], "cryptoFunctions": FUNCS.get(f["primitive"], ["unknown"])}
    if f.get("key_size"): ap["parameterSetIdentifier"] = str(f["key_size"])
    if f.get("classical_bits"): ap["classicalSecurityLevel"] = int(f["classical_bits"])
    if f.get("nist_quantum_level") is not None: ap["nistQuantumSecurityLevel"] = int(f["nist_quantum_level"])
    if name == "AES-ECB": ap["mode"] = "ecb"
    cp = {"assetType": "algorithm", "algorithmProperties": ap}
    if f.get("oid"): cp["oid"] = f["oid"]
    return {"type": "cryptographic-asset", "bom-ref": f"crypto/algorithm/{_slug(name)}", "name": name, "cryptoProperties": cp,
            "evidence": {"occurrences": []}, "properties": []}


def _finding_occurrence(f):
    owner = f.get("owner", "unassigned")
    context = f"[{f['layer']}] {f.get('evidence', '')} | algorithm: {f['algorithm']} | owner: {owner}"
    occurrence = {"location": f["location"], "additionalContext": context[:500]}
    if f.get("line"):
        occurrence["line"] = f["line"]
    offset = f.get("meta", {}).get("offset")
    if offset is not None:
        occurrence["offset"] = offset
    return occurrence


def _merge_finding_properties(component, finding):
    props = {p["name"]: p["value"] for p in component.get("properties", [])}
    severity_rank = {severity: index for index, severity in enumerate(SEVERITIES)}
    severity = finding.get("severity", "MEDIUM")
    if props.get("cryptobom:severity") in severity_rank:
        severity = min((props["cryptobom:severity"], severity), key=severity_rank.get)
    props.update({
        "cryptobom:severity": severity,
        "cryptobom:quantum-status": finding.get("quantum_status") or "unknown",
        "cryptobom:hndl-exposure": str(bool(finding.get("hndl"))).lower(),
        "cryptobom:pqc-target": finding.get("pqc_target") or "none required",
    })
    algorithms = set(filter(None, props.get("cryptobom:detected-algorithms", "").split(", ")))
    algorithms.add(finding["algorithm"])
    props["cryptobom:detected-algorithms"] = ", ".join(sorted(algorithms))
    if finding.get("rationale"):
        props["cryptobom:rationale"] = finding["rationale"][:500]
    component["properties"] = [{"name": name, "value": value} for name, value in props.items()]


def _protocol_version(name):
    if name.startswith("TLSv"):
        return name[4:]
    return name


def _is_protocol_finding(finding):
    return finding["algorithm"].startswith(("TLSv", "SSLv"))


def build_cbom(result, target_name="scan-target", owner=None):
    comps, algo_index, protocol_index = [], {}, {}
    for f in result["findings"]:
        name = f["algorithm"]
        if _is_protocol_finding(f):
            version = _protocol_version(name)
            key = (f["location"], version)
            c = protocol_index.get(key)
            if c is None:
                c = {"type": "cryptographic-asset", "bom-ref": f"crypto/protocol/{_slug(f['location'])}-{_h(*key)}",
                     "name": f"{name} @ {f['location']}",
                     "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": version}},
                     "evidence": {"occurrences": []}, "properties": []}
                protocol_index[key] = c
                comps.append(c)
        elif f.get("base_algorithm") == "OpenSSL":
            match = re.search(r"OpenSSL\s+([^\s(]+)", name, re.I)
            version = match.group(1) if match else None
            ref = f"lib/openssl-{_slug(version)}" if version else f"lib/openssl-{_h(f['location'])}"
            c = next((item for item in comps if item["bom-ref"] == ref), None)
            if c is None:
                c = {"type": "library", "bom-ref": ref, "name": "OpenSSL",
                     **({"version": version} if version else {}), "evidence": {"occurrences": []}, "properties": []}
                comps.append(c)
        else:
            c = algo_index.get(name)
            if c is None:
                c = algo_index[name] = _algo_component(f)
                comps.append(c)
            owners = c.setdefault("_owners", set())
            owners.add(f.get("owner", "unassigned"))
        _merge_finding_properties(c, f)
        occ = c.setdefault("evidence", {"occurrences": []})["occurrences"]
        occ.append(_finding_occurrence(f))
    for c in comps:
        if "_owners" in c:
            c["properties"].append({"name": "cryptobom:owners", "value": ", ".join(sorted(c.pop("_owners")))[:500]})
    # certificates + their key material
    for cert in result["certificates"]:
        cid = _h(cert["location"], cert["serial"], cert["subject"])
        sig_name = cert["signature_algorithm"]
        sig_ref = f"crypto/algorithm/{_slug(sig_name)}"
        if not any(c["bom-ref"] == sig_ref for c in comps):
            comps.append({"type": "cryptographic-asset", "bom-ref": sig_ref, "name": sig_name,
                          "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "cryptoFunctions": ["sign", "verify"]}}})
        key_ref = f"crypto/key/{cid}"
        key_algo = cert["key_algorithm"] or "unknown"
        km = {"type": "public-key", "size": cert["key_size"]} if cert["key_size"] else {"type": "public-key"}
        km["id"] = key_algo
        comps.append({"type": "cryptographic-asset", "bom-ref": key_ref, "name": f"{key_algo} public key ({cert['subject'][:60]})",
                      "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": km}})
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/certificate/{cid}", "name": cert["subject"][:120] or "certificate",
                      "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                          "subjectName": cert["subject"], "issuerName": cert["issuer"], "notValidBefore": cert["not_before"],
                          "notValidAfter": cert["not_after"], "signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": key_ref,
                          "certificateFormat": "X.509"}},
                      "evidence": {"occurrences": [{"location": cert["location"]}]},
                      "properties": [{"name": "cryptobom:owners", "value": cert.get("owner", "unassigned")},
                                     {"name": "cryptobom:expired", "value": str(cert["expired"]).lower()},
                                     {"name": "cryptobom:days-left", "value": str(cert["days_left"])}]})
    # TLS protocol observations enrich protocol findings and are also retained when no finding exists.
    for t in result["tls"]:
        if not t.get("reachable"): continue
        vers = [v for v, ok in t["versions"].items() if ok]
        neg = t["negotiated"]
        version = _protocol_version(neg["version"])
        key = (t["location"], version)
        c = protocol_index.get(key)
        if c is None:
            c = {"type": "cryptographic-asset", "bom-ref": f"crypto/protocol/{_slug(t['location'])}-{_h(*key)}",
                 "name": f"TLS @ {t['location']}",
                 "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": version}},
                 "evidence": {"occurrences": []}, "properties": []}
            protocol_index[key] = c
            comps.append(c)
        proto = c["cryptoProperties"]["protocolProperties"]
        algorithms = [f"crypto/algorithm/{_slug(f['algorithm'])}" for f in result["findings"]
                      if f["location"] == t["location"] and f["layer"] == "tls" and f["algorithm"] in algo_index]
        cipher = {"name": neg["cipher"], "algorithms": algorithms[:6]}
        suites = proto.setdefault("cipherSuites", [])
        if not any(item["name"] == cipher["name"] for item in suites):
            suites.append(cipher)
        for prop, value in (
            ("cryptobom:supported-versions", ",".join(vers)),
            ("cryptobom:key-exchange-group", t.get("group") or "unknown"),
            ("cryptobom:pq-hybrid", str(t.get("pq_hybrid")).lower() if t.get("pq_hybrid") is not None else "unknown"),
        ):
            existing = next((p for p in c["properties"] if p["name"] == prop), None)
            if existing is None:
                c["properties"].append({"name": prop, "value": value})
            elif existing["value"] != value and prop == "cryptobom:supported-versions":
                existing["value"] = ",".join(sorted(set(existing["value"].split(",")) | set(vers)))
        if not c["evidence"]["occurrences"]:
            c["evidence"]["occurrences"].append({"location": t["location"]})
    for lib in result["libraries"]:
        comps.append({"type": "library", "bom-ref": f"lib/{_slug(lib['name'])}-{_h(lib['manifest'], lib.get('version'))}",
                      "name": lib["name"], **({"version": lib["version"]} if lib.get("version") else {}),
                      "properties": [{"name": "cryptobom:manifest", "value": lib["manifest"]}] + ([{"name": "cryptobom:note", "value": lib["note"]}] if lib.get("note") else [])})
    target_ref = "target"
    s = result["summary"]
    md = {"type": "application", "name": target_name, "bom-ref": target_ref}
    if owner:
        md["supplier"] = {"name": owner}
        md["properties"] = [{"name": "cryptobom:owner", "value": owner}]
    cbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "CryptoBOM-Guard", "version": TOOL_VERSION}]},
                         "component": md},
            "components": comps,
            "dependencies": [{"ref": target_ref, "dependsOn": [c["bom-ref"] for c in comps]}],
            "properties": [{"name": "cryptobom:quantum-readiness-score", "value": str(s["quantum_readiness_score"])},
                           {"name": "cryptobom:hndl-exposed", "value": str(s["hndl_exposed"]).lower()}]}
    return cbom


def validate_cbom(cbom):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cbom))
    return {"valid": err is None, "schema": "CycloneDX 1.6 (strict)", "errors": [] if err is None else [str(err.data)[:2000]]}


def findings_from_cbom(cbom):
    """Rebuild findings from a CBOM so /api/remediate can accept 'the current CBOM JSON'."""
    out = []
    for c in cbom.get("components", []):
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        if "cryptobom:severity" not in props: continue
        for o in c.get("evidence", {}).get("occurrences", []):
            ctx = o.get("additionalContext", "")
            m = re.match(r"\[(\w+)\]\s*(.*)", ctx)
            out.append({"layer": m.group(1) if m else "source", "location": o.get("location", ""), "line": o.get("line"),
                        "algorithm": c["name"], "base_algorithm": c["name"].split("-")[0], "severity": props["cryptobom:severity"],
                        "quantum_status": props.get("cryptobom:quantum-status"), "hndl": props.get("cryptobom:hndl-exposure") == "true",
                        "pqc_target": None if props.get("cryptobom:pqc-target") == "none required" else props.get("cryptobom:pqc-target"),
                        "owner": (re.search(r"owner: (.*)$", ctx) or [None, "unassigned"])[1],
                        "evidence": m.group(2) if m else ctx, "rationale": "", "meta": {}})
    return out
