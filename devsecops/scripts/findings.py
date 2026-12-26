#!/usr/bin/env python3
"""Findings engine: the deterministic trust layer between LLM agents and the findings register.

  python findings.py prepare  [project] [--scope full|path,path]   merge agent parts + reconcile scanner candidates
                                                                    + mechanical evidence check -> out/draft.json
  python findings.py finalize [project]    apply verifier verdicts (constrained) + human decisions, stable IDs,
                                           scope-aware resolution, tamper-evident history, render reports
  python findings.py render   [project]    merge parts/_summary.json and re-render (never edits history)
  python findings.py gate     [project] [--fail-on high] [--strict]   CI exit code

Trust rules enforced here (not by prompts):
  * Evidence must be an exact, contiguous, minimum-length match at the cited line, or a real scanner candidate.
  * High/critical scanner candidates can't silently vanish: referenced, dismissed with a reason, or auto-promoted.
    Deterministic ones (secrets, dependency CVEs) are always promoted; only a human decision can close them.
  * The verifier needs mechanically verified counter-evidence to drop a finding; it can't drop deterministic ones.
  * A finding is "resolved" only when its evidence no longer exists in the code; out-of-scope findings carry forward.
  * Risk decisions need owner, reason and ISO expiry <= 366 days; keyed by fingerprint.
  * Secrets are redacted in every output; evidence is re-verifiable through hashes.
Stdlib only.
"""
import argparse
import base64
import datetime as dt
import hashlib
import html
import json
import os
import re
import secrets
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan import redact, safe_dir, is_link  # noqa: E402

KIT_VERSION = "0.2.0"
SEV = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEV)}
EFFORT_RANK = {"S": 0, "M": 1, "L": 2}
MIN_SNIPPET_CHARS = 20
MAX_EVIDENCE_FILE = 5_000_000
ENUMS = {
    "severity": SEV,
    "confidence": ["confirmed", "likely", "needs-verification"],
    "type": ["vulnerability", "business-logic", "weakness", "hardening", "supply-chain", "secret", "process"],
    "category": ["authn", "authz", "injection", "business-logic", "data-protection", "secrets", "crypto", "config",
                 "supply-chain", "iac", "ci-cd", "container", "logging-audit", "availability", "other"],
}
# Synonyms agents commonly produce -> canonical enum values (unknown values are still rejected)
ALIASES = {
    "category": {"authorization": "authz", "access-control": "authz", "access control": "authz", "bola": "authz",
                 "idor": "authz", "authentication": "authn", "auth": "authn", "session": "authn",
                 "sqli": "injection", "sql-injection": "injection", "xss": "injection", "ssrf": "injection",
                 "logic": "business-logic", "business logic": "business-logic", "race-condition": "business-logic",
                 "logging": "logging-audit", "audit": "logging-audit", "logging/audit": "logging-audit",
                 "secret": "secrets", "credentials": "secrets", "cryptography": "crypto", "configuration": "config",
                 "misconfiguration": "config", "dependencies": "supply-chain", "dependency": "supply-chain",
                 "ci": "ci-cd", "cicd": "ci-cd", "pipeline": "ci-cd", "docker": "container", "infrastructure": "iac",
                 "privacy": "data-protection", "pii": "data-protection", "data-exposure": "data-protection",
                 "dos": "availability", "denial-of-service": "availability", "rate-limiting": "availability"},
    "type": {"vuln": "vulnerability", "bug": "vulnerability", "logic": "business-logic", "misconfiguration": "weakness",
             "best-practice": "hardening", "defense-in-depth": "hardening", "dependency": "supply-chain",
             "credential": "secret", "secrets": "secret"},
    "confidence": {"high": "confirmed", "medium": "likely", "low": "needs-verification", "unverified": "needs-verification"},
    "severity": {"informational": "info", "moderate": "medium", "crit": "critical"},
}
REQUIRED = ["title", "severity", "severity_rationale", "confidence", "type", "category", "location", "evidence",
            "impact", "remediation", "test"]
SECRET_TOOLS = {"gitleaks", "builtin-secrets"}
DEP_TOOLS = {"pip-audit", "npm-audit", "osv-scanner"}


# ---------------------------------------------------------------- io
def paths(root: Path) -> dict:
    d = root / ".devsecops"
    return {"dir": d, "out": d / "out", "parts": d / "out" / "parts", "hist": d / "history",
            "draft": d / "out" / "draft.json", "final": d / "out" / "findings.json",
            "decisions": d / "decisions.json", "config": d / "config.json",
            "summary": d / "out" / "scan-summary.json", "cands": d / "out" / "candidates.json"}


def jload(p: Path, default):
    try:
        if is_link(p):
            print(f"warning: ignoring linked file {p}", file=sys.stderr)
            return default
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        if p.exists():
            print(f"warning: cannot parse {p}: {e}", file=sys.stderr)
        return default


def jsave(root: Path, p: Path, data):
    safe_dir(p.parent, root)
    if p.exists() and is_link(p):
        sys.exit(f"refusing to write through link {p}")
    p.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")


def tsave(root: Path, p: Path, text: str):
    safe_dir(p.parent, root)
    if p.exists() and is_link(p):
        sys.exit(f"refusing to write through link {p}")
    p.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------- coercion & normalization
def s(x, n=4000) -> str:
    if x is None:
        return ""
    if isinstance(x, (list, tuple)):
        x = "\n".join(map(str, x))
    elif isinstance(x, dict):
        x = json.dumps(x, ensure_ascii=False)
    return str(x)[:n]


def to_int(x) -> int:
    try:
        return max(0, int(str(x).strip()))
    except (TypeError, ValueError):
        return 0


def ws(t: str) -> str:
    return re.sub(r"\s+", " ", t).strip()


def npath(p) -> str:
    p = s(p, 500).replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return str(PurePosixPath(p)) if p else ""


def nsym(sym) -> str:
    return re.sub(r"\W+", "", s(sym, 200).split("(")[0].split(".")[-1].split("::")[-1]).lower()


def slug(t) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s(t, 300).lower()).strip("-")[:32]


def normalize_finding(f) -> dict:
    if not isinstance(f, dict):
        return {"_invalid": f"finding is {type(f).__name__}, expected object"}
    g = dict(f)
    for k in ("title", "severity_rationale", "impact", "exploit_scenario", "test", "cwe", "owasp", "source"):
        if k in g:
            g[k] = s(g[k], 2000)
    for k in ("severity", "confidence", "type", "category"):
        if k in g:
            v = s(g[k], 40).strip().lower().replace("_", "-")
            g[k] = ALIASES.get(k, {}).get(v, ALIASES.get(k, {}).get(v.replace("-", " "), v))
    loc = g.get("location") if isinstance(g.get("location"), dict) else {}
    g["location"] = {"file": npath(loc.get("file")), "line": to_int(loc.get("line")), "symbol": s(loc.get("symbol"), 200)}
    ev = g.get("evidence")
    ev = ev if isinstance(ev, list) else [ev] if isinstance(ev, dict) else []
    g["evidence"] = [{**e, "file": npath(e.get("file")) if e.get("file") else "", "line": to_int(e.get("line")),
                      "snippet": s(e.get("snippet"), 3000) if e.get("snippet") else "",
                      "cid": s(e.get("cid"), 20), "tool": s(e.get("tool"), 60), "output": s(e.get("output"), 600),
                      "note": s(e.get("note"), 400)} for e in ev if isinstance(e, dict)]
    av = g.get("asvs")
    g["asvs"] = sorted({str(x).strip().lstrip("Vv") for x in (av if isinstance(av, list) else [av] if av else [])
                        if re.fullmatch(r"[Vv]?\d+\.\d+\.\d+", str(x).strip())})
    if not g["asvs"]:
        g.pop("asvs")
    sv, tags = g.pop("standards", None), {}  # {"<pack>": ["<requirement id>", ...]}; ids checked against the pack at finalize
    for k, v in (sv.items() if isinstance(sv, dict) else []):
        ids = {str(x).strip() for x in (v if isinstance(v, list) else [v]) if isinstance(x, (str, int, float))}
        ids = sorted(i for i in ids if re.fullmatch(r"[\w .:/()-]{1,60}", i))
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", str(k)) and ids:
            tags[str(k)] = ids[:20]
    if tags:
        g["standards"] = tags
    rem =g.get("remediation") if isinstance(g.get("remediation"), dict) else {}
    steps = rem.get("steps")
    steps = [s(x, 500) for x in steps] if isinstance(steps, list) else ([s(steps, 500)] if steps else [])
    eff = s(rem.get("effort"), 2).upper()
    g["remediation"] = {"summary": s(rem.get("summary"), 1000), "steps": steps, "effort": eff if eff in EFFORT_RANK else ""}
    return g


def schema_errors(f: dict) -> list:
    if "_invalid" in f:
        return [f["_invalid"]]
    errs = [f"missing {k}" for k in REQUIRED if not f.get(k)]
    for k, allowed in ENUMS.items():
        if f.get(k) and f[k] not in allowed:
            errs.append(f"{k}={f[k]!r} invalid (allowed: {'|'.join(allowed)})")
    for k in ("summary", "steps", "effort"):
        if not f["remediation"].get(k):
            errs.append(f"missing remediation.{k}")
    if not f["location"]["file"]:
        errs.append("missing location.file")
    if f.get("cwe") and not re.fullmatch(r"CWE-\d+", f["cwe"]):
        f.pop("cwe")
    return errs


# ---------------------------------------------------------------- evidence
def read_lines(root: Path, rel: str):
    if not rel or rel.startswith("../") or re.match(r"^[A-Za-z]:|^/", rel):
        return None
    fp = (root / rel)
    try:
        rp = fp.resolve()
        if not rp.is_relative_to(root.resolve()) or not rp.is_file() or rp.stat().st_size > MAX_EVIDENCE_FILE:
            return None
        return rp.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None


def snippet_lines(snippet: str) -> list:
    return [ws(l) for l in snippet.splitlines() if ws(l) and ws(l) not in ("...", "…", "// ...", "# ...")]


def hash_lines(lines: list) -> str:
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:24]


def find_snippet(lines: list, want: list, line: int, slack: int = 3) -> bool:
    if not want:
        return False
    norm = [ws(l) for l in lines]
    norm_ne = [(i, l) for i, l in enumerate(norm) if l]  # ignore blank lines inside snippets
    lo, hi = max(0, line - 1 - slack), min(len(norm), line - 1 + slack + len(want) + 4)
    window = [l for i, l in norm_ne if lo <= i < hi]
    return any(window[k:k + len(want)] == want for k in range(0, len(window) - len(want) + 1))


def check_snippet_ev(e: dict, root: Path, loc_file: str, require_loc=True) -> str:
    if require_loc and e["file"].lower() != loc_file.lower() and not e.get("related"):
        return "location_mismatch"
    want = snippet_lines(e["snippet"])
    if sum(len(w.replace(" ", "")) for w in want) < MIN_SNIPPET_CHARS:
        return "snippet_too_short"
    if not e["line"]:
        return "line_required"
    lines = read_lines(root, e["file"])
    if lines is None:
        return "file_missing"
    return "ok" if find_snippet(lines, want, e["line"]) else "snippet_mismatch"


def check_evidence(e: dict, root: Path, loc_file: str, cands: dict) -> str:
    if e.get("snippet") and e.get("file"):
        return check_snippet_ev(e, root, loc_file)
    if e.get("cid"):
        c = cands.get(e["cid"])
        if not c:
            return "unknown_candidate"
        if e.get("tool") and e["tool"] != c["tool"]:
            return "candidate_tool_mismatch"
        e.update(tool=c["tool"], output=c["message"], file=c["file"], line=c["line"], rule=c["rule"])
        return "ok"
    if e.get("tool"):
        match = [c for c in cands.values() if c["tool"] == e["tool"] and c["file"].lower() == (e.get("file") or loc_file).lower()
                 and (not e.get("rule") or c["rule"] == e.get("rule"))]
        if match:
            e.update(cid=match[0]["cid"], output=match[0]["message"], rule=match[0]["rule"], line=match[0]["line"])
            return "ok"
        return "tool_output_not_found"
    return "unverifiable"


def seal_evidence(e: dict):
    """Store a hash for later re-verification, then redact secrets from what is displayed."""
    if e.get("snippet"):
        e["snippet_hash"] = hash_lines(snippet_lines(e["snippet"]))
        e["snippet_lines"] = len(snippet_lines(e["snippet"]))
        e["snippet"] = redact(e["snippet"])
    if e.get("output"):
        e["output"] = redact(e["output"])


def evidence_still_present(f: dict, root: Path, cand_list: list) -> bool:
    """For resolution: does any sealed snippet still exist in the file, or does the scanner still report it?"""
    for e in f.get("evidence", []):
        if e.get("cid") and e.get("tool"):
            if any(c.get("tool") == e["tool"] and c.get("file") == e.get("file") and
                   (not e.get("rule") or c.get("rule") == e.get("rule")) for c in cand_list):
                return True
        if e.get("snippet_hash") and e.get("file"):
            lines = read_lines(root, e["file"])
            if lines is None:
                continue
            norm = [ws(l) for l in lines if ws(l)]
            n = e.get("snippet_lines") or 1
            for k in range(0, max(0, len(norm) - n + 1)):
                if hash_lines(norm[k:k + n]) == e["snippet_hash"]:
                    return True
    return False


def is_comment_only(snippet: str) -> bool:
    ls = [l.strip() for l in snippet.splitlines() if l.strip()]
    return bool(ls) and all(re.match(r"^(#|//|/\*|\*|--|<!--|;|')", l) for l in ls)


# ---------------------------------------------------------------- fingerprints
def fingerprint(f: dict) -> str:
    loc = f["location"]
    anchor = nsym(loc.get("symbol"))
    if not anchor:
        sn = next((e for e in f["evidence"] if e.get("snippet_hash")), None)
        anchor = "h:" + sn["snippet_hash"][:10] if sn else f"L{loc.get('line', 0) // 50}"
    key = f"{f.get('category')}|{loc['file'].lower()}|{anchor}|{(f.get('cwe') or slug(f.get('title')))}"
    return hashlib.sha1(key.encode()).hexdigest()[:16]


# ---------------------------------------------------------------- candidates → findings
def cand_category(c: dict) -> tuple:
    if c["tool"] in SECRET_TOOLS:
        return "secret", "secrets", "CWE-798"
    if c["tool"] in DEP_TOOLS:
        return "supply-chain", "supply-chain", "CWE-1395"
    if c["tool"] == "trivy":
        return "weakness", "config", ""
    return "vulnerability", "other", ""


def promote_candidate(c: dict, dismissed_reason: str = "") -> dict:
    typ, cat, cwe = cand_category(c)
    fix = {"secret": ("Remove the secret from the code, rotate it at the provider, and load it from a secret manager.",
                      ["Revoke/rotate the credential at its provider (deleting it from code does not invalidate it)",
                       "Load it from environment or a secret manager", "Purge it from VCS history if committed",
                       "Add secret scanning as a blocking CI step"]),
           "supply-chain": ("Upgrade the affected dependency to a fixed version.",
                            ["Upgrade to the fixed version reported by the scanner", "Regenerate the lockfile",
                             "Run the test suite", "If no fix exists, assess reachability and record a decision"])}.get(
        typ, ("Triage this scanner result: confirm in code and fix, or record a false-positive decision.",
              ["Review the flagged code", "Fix or record a human decision with reason"]))
    f = {
        "title": f"[{c['tool']}] {c['rule']}"[:120], "severity": c["severity"],
        "severity_rationale": f"Scanner severity ({c['tool']}); not yet calibrated by a reviewer.",
        "confidence": "likely" if c.get("deterministic") else "needs-verification",
        "type": typ, "category": cat, "location": {"file": c["file"], "line": c["line"], "symbol": ""},
        "evidence": [{"cid": c["cid"], "tool": c["tool"], "rule": c["rule"], "output": c["message"], "file": c["file"],
                      "line": c["line"], "check": "ok"}],
        "impact": "Reported by a deterministic scanner. Treat as real until a reviewer or owner proves otherwise.",
        "remediation": {"summary": fix[0], "steps": fix[1], "effort": "S"},
        "test": "Re-run the scanner in CI; the result must no longer be reported.",
        "source": "scanner-auto", "auto_promoted": True, "deterministic": bool(c.get("deterministic")),
    }
    if cwe:
        f["cwe"] = cwe
    if dismissed_reason:
        f["agent_dismissal"] = dismissed_reason[:300]
    return f


# ---------------------------------------------------------------- prepare
PLATFORM_FILE = re.compile(r"(^|/)(\.github|\.gitlab-ci|\.circleci|azure-pipelines|jenkinsfile|docker|compose|helm|charts|k8s|"
                           r"kubernetes|terraform|infra)|\.(tf|tfvars|hcl|bicep)$|(^|/)\.env|(lock|requirements[\w.-]*\.txt|"
                           r"package\.json|pyproject\.toml|go\.(mod|sum)|pom\.xml|\.csproj)$", re.I)
DEFERRING = re.compile(r"belongs to (the )?\w+ review|other review|another review|out of (my|this) scope|"
                       r"handled by|not (my|this reviewer'?s) (area|responsibility)|appsec review|platform review", re.I)


SSDF_COVERS = [(r"^zizmor/unpinned-uses|mutable-action-tag|unpinned", "SSDF.PO.3.2.02"),
               (r"^zizmor/excessive-permissions", "SSDF.PS.1.1.06"),
               (r"^zizmor/dangerous-triggers", "SSDF.PO.5.1.02")]


def candidate_owner(c: dict) -> str:
    """Which reviewer is accountable for a scanner candidate: platform (CI/IaC/deps/secrets in config) or appsec (code)."""
    if c.get("tool") in DEP_TOOLS or c.get("tool") in ("trivy", "zizmor", "hadolint", "checkov", "dast-builtin", "zap"):
        return "platform"
    return "platform" if PLATFORM_FILE.search(c.get("file", "")) else "appsec"


def parse_scope(scope: str) -> list:
    scope = (scope or "full").strip()
    if scope.lower() == "full":
        return []
    return [npath(x).rstrip("/") for x in scope.split(",") if x.strip()]


def in_scope(f: dict, prefixes: list) -> bool:
    if not prefixes:
        return True
    fp = f.get("location", {}).get("file", "").lower()
    return any(fp == p.lower() or fp.startswith(p.lower() + "/") for p in prefixes)


def cmd_prepare(root: Path, scope: str):
    P = paths(root)
    cand_list = (jload(P["cands"], []) or []) + (jload(P["out"] / "dast-candidates.json", []) or [])  # static + runtime (DAST)
    cands = {c["cid"]: c for c in cand_list if isinstance(c, dict) and c.get("cid")}
    prefixes = parse_scope(scope)
    raw, coverage, questions, dismissed, warnings = [], [], [], {}, []
    parts = sorted(p for p in P["parts"].glob("*.json") if not p.name.startswith("_"))
    if not parts:
        sys.exit(f"no agent outputs in {P['parts']}")
    for part in parts:
        data = jload(part, None)
        if not isinstance(data, dict):
            warnings.append(f"part {part.name} is not a JSON object; ignored")
            continue
        for f in data.get("findings", []) if isinstance(data.get("findings"), list) else []:
            g = normalize_finding(f)
            g.setdefault("source", part.stem)
            raw.append(g)
        coverage += [c for c in data.get("coverage", []) if isinstance(c, dict)] if isinstance(data.get("coverage"), list) else []
        questions += [q for q in data.get("open_questions", []) if isinstance(q, dict)] if isinstance(data.get("open_questions"), list) else []
        for d in data.get("dismissed_candidates", []) if isinstance(data.get("dismissed_candidates"), list) else []:
            if not (isinstance(d, dict) and d.get("cid") in cands):
                continue
            reason = s(d.get("reason"), 300)
            owner = candidate_owner(cands[d["cid"]])
            agent = re.sub(r"-\d+$", "", part.stem)  # appsec-3 (sharded run) -> appsec
            if agent not in (owner, "review"):
                warnings.append(f"{d['cid']} dismissal by '{agent}' ignored: candidate belongs to '{owner}' reviewer")
                continue
            if DEFERRING.search(reason):
                warnings.append(f"{d['cid']} dismissal ignored: reason defers to another review instead of evidence")
                continue
            dismissed[d["cid"]] = {"cid": d["cid"], "reason": reason, "by": part.stem}

    # mechanical validation, per finding (before any merge: invalid evidence can't borrow valid evidence)
    valid, rejected = [], []
    for g in raw:
        errs = schema_errors(g)
        checks = [check_evidence(e, root, g["location"]["file"], cands) for e in g.get("evidence", [])] if not errs else []
        for e, c in zip(g.get("evidence", []), checks):
            e["check"] = c
        anchored = any(c == "ok" and (e.get("file") or "").lower() == g["location"]["file"].lower()
                       for e, c in zip(g.get("evidence", []), checks))
        if errs or not checks or not all(c == "ok" for c in checks) or not anchored:
            why = errs or [f"evidence: {', '.join(checks) or 'none'}" + ("" if anchored else "; no evidence at location.file")]
            rejected.append({"title": s(g.get("title"), 160) or "?", "source": g.get("source"), "reason": "; ".join(why)[:300],
                             "location": g.get("location")})
            continue
        for e in g["evidence"]:
            seal_evidence(e)
        g["title"], g["impact"] = redact(g["title"]), redact(g["impact"])
        valid.append(g)

    # scanner hits already decided by a deterministic SSDF control are covered there (no agent tokens, no duplicates)
    ssdf = jload(P["out"] / "ssdf.json", {}) or {}
    ssdf_verdicts = {x["rule_id"]: x["verdict"] for x in ssdf.get("rules", [])} if isinstance(ssdf, dict) else {}
    for c in cand_list:
        if not isinstance(c, dict) or c.get("cid") in dismissed:
            continue
        rule = next((r for pat, r in SSDF_COVERS if re.search(pat, f"{c.get('tool')}/{c.get('rule')}", re.I)), None)
        if rule and ssdf_verdicts.get(rule) in ("PASS", "FAIL"):
            dismissed[c["cid"]] = {"cid": c["cid"], "by": "ssdf",
                                   "reason": f"covered by deterministic control {rule} ({ssdf_verdicts[rule]}) — see ssdf-report.json"}

    # reconcile scanner candidates
    referenced = {e["cid"] for g in valid for e in g["evidence"] if e.get("cid")}
    promoted, unreviewed = [], 0
    for c in cand_list:
        if not isinstance(c, dict) or c.get("cid") in referenced or not in_scope({"location": {"file": c.get("file", "")}}, prefixes):
            continue
        high = SEV_RANK.get(c.get("severity"), 4) <= 1
        d = dismissed.get(c["cid"])
        if c.get("deterministic") and high:
            promoted.append(promote_candidate(c, d["reason"] if d else ""))     # agents can't dismiss these
        elif high and not (d and len(d["reason"]) >= 10):
            promoted.append(promote_candidate(c))
        elif not d:
            unreviewed += 1
    if unreviewed:
        coverage.append({"area": "scanner candidates (medium/low)", "status": "partial",
                         "notes": f"{unreviewed} medium/low scanner candidates were not reviewed by an agent"})

    # dedupe by fingerprint (all inputs already individually valid)
    by_fp = {}
    for g in valid + promoted:
        g["fingerprint"] = fingerprint(g)
        if g["fingerprint"] in by_fp:
            h = by_fp[g["fingerprint"]]
            keep, other = (g, h) if SEV_RANK[g["severity"]] < SEV_RANK[h["severity"]] else (h, g)
            keep["evidence"] = keep["evidence"] + [e for e in other["evidence"] if e not in keep["evidence"]]
            keep["source"] = "+".join(sorted({*s(keep["source"]).split("+"), *s(other["source"]).split("+")}))
            keep["deterministic"] = keep.get("deterministic") or other.get("deterministic")
            by_fp[g["fingerprint"]] = keep
        else:
            by_fp[g["fingerprint"]] = g
    draft = list(by_fp.values())
    for i, g in enumerate(draft, 1):
        g["draft_id"] = f"D-{i:03d}"

    jsave(root, P["draft"], {"scope": scope or "full", "findings": draft, "rejected": rejected,
                             "dismissed": [d for cid, d in dismissed.items() if cid not in {e.get("cid") for g in promoted for e in g["evidence"]}],
                             "coverage": coverage, "open_questions": questions, "warnings": warnings})
    print(f"draft: {len(draft)} findings ({len(promoted)} auto-promoted from scanners), {len(rejected)} rejected by "
          f"mechanical checks, {len(dismissed)} candidates dismissed by agents")
    for r in rejected:
        print(f"  rejected: {r['title'][:70]} -> {r['reason'][:120]}")
    print(f"wrote {P['draft'].relative_to(root).as_posix()}")


# ---------------------------------------------------------------- finalize
def valid_decision(d) -> str:
    if not isinstance(d, dict):
        return "not an object"
    if d.get("status") not in ("accepted", "false-positive"):
        return "status must be accepted|false-positive"
    if not s(d.get("owner")).strip() or len(s(d.get("reason")).strip()) < 10:
        return "owner and reason (>=10 chars) required"
    if not re.fullmatch(r"[0-9a-f]{16}", s(d.get("fingerprint"))):
        return "fingerprint required (decisions are keyed by fingerprint, not id)"
    try:
        exp = dt.date.fromisoformat(s(d.get("expires")))
    except ValueError:
        return "expires must be an ISO date YYYY-MM-DD"
    if exp > dt.date.today() + dt.timedelta(days=366):
        return "expiry more than 12 months ahead"
    return ""


def apply_verdict(f: dict, v: dict, root: Path) -> tuple:
    """Return (keep: bool, note). Enforces verifier constraints mechanically."""
    verdict = s(v.get("verdict")).lower()
    note = redact(s(v.get("note"), 500))
    high = SEV_RANK[f["severity"]] <= 1
    if verdict == "drop":
        ce = v.get("counter_evidence") if isinstance(v.get("counter_evidence"), list) else []
        ce_ok = bool(ce)
        for e in ce:
            if not isinstance(e, dict):
                ce_ok = False
                break
            e2 = {"file": npath(e.get("file")), "line": to_int(e.get("line")), "snippet": s(e.get("snippet"), 3000)}
            if check_snippet_ev(e2, root, "", require_loc=False) != "ok" or is_comment_only(e2["snippet"]):
                ce_ok = False
                break
        if f.get("deterministic"):
            f["confidence"] = "needs-verification"
            f["verification"] = f"Verifier disputed (cannot drop scanner-deterministic finding; needs a human decision): {note}"
            return True, ""
        if not ce_ok:
            f["confidence"] = "needs-verification"
            f["verification"] = f"Verifier proposed drop without verifiable counter-evidence (kept): {note}"
            return True, ""
        f["dropped_counter_evidence"] = [{"file": npath(e.get("file")), "line": to_int(e.get("line")),
                                          "snippet": redact(s(e.get("snippet"), 1500))} for e in ce]
        return False, note
    if verdict == "adjust":
        new_sev = s(v.get("severity")).lower()
        if new_sev in SEV:
            if high and SEV_RANK[new_sev] - SEV_RANK[f["severity"]] > 1:
                new_sev = SEV[SEV_RANK[f["severity"]] + 1]  # at most one level down for high/critical
            f["severity"] = new_sev
        if s(v.get("confidence")).lower() in ENUMS["confidence"]:
            f["confidence"] = s(v.get("confidence")).lower()
        if v.get("severity_rationale"):
            f["severity_rationale"] = redact(s(v.get("severity_rationale"), 600))
    if note:
        f["verification"] = note
    return True, ""


def chain_hash(p: Path) -> str:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return ""


def cmd_finalize(root: Path):
    P = paths(root)
    draft = jload(P["draft"], None)
    if not isinstance(draft, dict):
        sys.exit("run `prepare` first")
    scope = draft.get("scope", "full")
    prefixes = parse_scope(scope)
    verdicts = {}
    for vf in sorted(P["parts"].glob("_verdicts*.json")):  # _verdicts.json or batched _verdicts-<n>.json
        data = jload(vf, []) or []
        for v in data if isinstance(data, list) else []:
            if isinstance(v, dict) and v.get("draft_id"):
                verdicts[v["draft_id"]] = v
    scan = jload(P["summary"], {}) or {}
    cfg = jload(P["config"], {}) or {}
    prev = jload(P["final"], {}) or {}
    ids = jload(P["hist"] / "ids.json", {}) or {}
    warnings = list(scan.get("warnings", [])) + list(draft.get("warnings", []))

    if (jload(P["out"] / "state.json", {}) or {}).get("mode") == "incremental" and scope != "full":
        since = s((jload(P["out"] / "baseline.json", {}) or {}).get("date"), 40)
        warnings.append(f"incremental run: only changes since {since} were reviewed; run a full assessment before a release")

    decisions, bad_decisions = {}, []
    for d in jload(P["decisions"], []) or []:
        why = valid_decision(d)
        if why:
            bad_decisions.append(f"{s(d.get('id') if isinstance(d, dict) else d, 40)}: {why}")
        else:
            decisions[d["fingerprint"]] = d
    if bad_decisions:
        warnings.append(f"{len(bad_decisions)} invalid decision(s) ignored: " + "; ".join(bad_decisions)[:400])

    kept, rejected, dropped = [], list(draft.get("rejected", [])), []
    for f in draft["findings"]:
        keep, note = apply_verdict(f, verdicts.get(f["draft_id"], {}), root)
        f["verified_by_agent"] = f["draft_id"] in verdicts
        if not f["verified_by_agent"]:
            f["verification"] = "Not reviewed by the AI verifier."
        if not keep:
            dropped.append({"title": f["title"], "severity": f["severity"], "location": f["location"],
                            "reason": note, "counter_evidence": f.get("dropped_counter_evidence", []),
                            "fingerprint": f["fingerprint"]})
            continue
        kept.append(f)

    # stable IDs: exact fingerprint, else carry forward a previous open finding at same file+category+cwe
    prev_findings = [x for x in prev.get("findings", []) if isinstance(x, dict)]
    used_prev = set()
    next_n = max([to_int(str(v).split("-")[-1]) for v in ids.values()] + [0]) + 1
    for f in kept:
        fp = f["fingerprint"]
        if fp not in ids:
            twin = next((p for p in prev_findings if p.get("fingerprint") not in used_prev
                         and p.get("fingerprint") not in {k["fingerprint"] for k in kept}
                         and p["location"]["file"].lower() == f["location"]["file"].lower()
                         and p.get("category") == f.get("category") and (p.get("cwe") or "") == (f.get("cwe") or "")
                         and (p.get("cwe") or nsym(p["location"].get("symbol")) == nsym(f["location"].get("symbol")))), None)
            if twin and twin.get("id"):
                ids[fp] = twin["id"]
                used_prev.add(twin["fingerprint"])
                f["previous_fingerprint"] = twin["fingerprint"]
            else:
                ids[fp] = f"DSO-{next_n:03d}"
                next_n += 1
        f["id"] = ids[fp]

    # scope-aware resolution of previous findings not re-raised
    cur_fps = {f["fingerprint"] for f in kept} | used_prev | {d["fingerprint"] for d in dropped}
    cand_list = [c for c in (jload(P["cands"], []) or []) if isinstance(c, dict)]
    tools_run = set(scan.get("tools_run", []))
    resolved, carried = [], []
    for p in prev_findings:
        if p.get("fingerprint") in cur_fps:
            continue
        scanner_tools = {e.get("tool") for e in p.get("evidence", []) if e.get("cid")}
        if not in_scope(p, prefixes):
            carried.append({**p, "trend": "carried (out of scope)"})
        elif evidence_still_present(p, root, cand_list):
            carried.append({**p, "trend": "unconfirmed (not re-raised; evidence still present)"})
        elif p.get("auto_promoted") and not scanner_tools <= tools_run:
            carried.append({**p, "trend": "unconfirmed (scanner not run this time)"})
        elif p.get("status") == "open":
            resolved.append({"id": p.get("id"), "title": p.get("title"), "severity": p.get("severity")})
    for p in dropped:
        prevp = next((x for x in prev_findings if x.get("fingerprint") == p["fingerprint"]), None)
        if prevp:  # previously confirmed issue now disputed with counter-evidence: needs a human, not silent removal
            carried.append({**prevp, "trend": "disputed by verifier", "verification": p["reason"]})

    prev_fps = {p.get("fingerprint") for p in prev_findings} | {p.get("previous_fingerprint") for p in prev_findings}
    for f in kept:
        f["trend"] = "persisting" if (f["fingerprint"] in prev_fps or f.get("previous_fingerprint")) else "new"
    all_findings = kept + carried

    for f in all_findings:  # decisions (human-owned) + clean-up
        d = decisions.get(f["fingerprint"])
        f["status"] = "open"
        f.pop("decision", None)
        if d:
            if dt.date.fromisoformat(d["expires"]) >= dt.date.today():
                f["status"] = d["status"]
                f["decision"] = {"owner": s(d["owner"], 100), "reason": s(d["reason"], 400), "expires": d["expires"]}
            else:
                f["decision_expired"] = d["expires"]
        for k in ("draft_id", "dropped_counter_evidence"):
            f.pop(k, None)
        if f.get("severity") not in SEV:
            f["severity"] = "critical"
        if f.get("status") not in ("open", "accepted", "false-positive"):
            f["status"] = "open"
    try:  # external-standard tags: keep ids that exist in the pack, derive the rest from ASVS tags via the crosswalk
        from standards import tag_findings
        warnings += tag_findings(root, all_findings)
    except (SystemExit, Exception) as e:  # a broken pack must not lose the run's findings
        warnings.append(f"external-standard tags skipped: {e}")
    all_findings.sort(key=lambda f: (f["status"] != "open", SEV_RANK[f["severity"]],
                                     EFFORT_RANK.get(f["remediation"].get("effort"), 9), f.get("id", "")))

    run_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)
    manifest = scan.get("manifest", {})
    prev_hashes = (prev.get("meta", {}).get("manifest") or {}).get("input_hashes", {})
    changed = [k for k, v in (manifest.get("input_hashes") or {}).items() if prev_hashes and prev_hashes.get(k) != v]
    if changed:
        warnings.append(f"human-owned inputs changed since previous run: {', '.join(changed)} (review the diff)")
    snaps = sorted(P["hist"].glob("run-*.json"))
    result = {
        "meta": {"project": s(cfg.get("project"), 100) or root.name, "run_id": run_id, "scope": scope if len(scope) <= 200 else f"incremental: {len(prefixes)} paths",
                 "kit_version": KIT_VERSION, "tools_run": scan.get("tools_run", []),
                 "tools_missing": sorted((scan.get("tools_missing") or {}).keys()),
                 "tools_skipped": scan.get("tools_skipped", {}), "tools_failed": scan.get("tools_failed", {}),
                 "candidates_total": scan.get("candidates_total", 0), "truncated": scan.get("truncated", False),
                 "previous_run": prev.get("meta", {}).get("run_id"), "warnings": warnings, "manifest": manifest,
                 "prev_snapshot_sha256": chain_hash(snaps[-1]) if snaps else ""},
        "summary": {},
        "coverage": merge_coverage(draft.get("coverage", []) + optional_coverage(P, scan), scan),
        "findings": all_findings,
        "resolved_since_last_run": resolved,
        "open_questions": dedupe_q(draft.get("open_questions", [])),
        "dismissed_candidates": draft.get("dismissed", []),
        "dropped_by_verifier": dropped,
        "rejected": rejected,
    }
    result["meta"]["measured_coverage"] = measured_coverage(root, prefixes)
    result["stats"] = stats(all_findings, rejected, resolved, dropped)
    jsave(root, P["final"], result)
    snap = P["hist"] / f"run-{run_id}.json"
    if snap.exists():
        sys.exit("refusing to overwrite history snapshot")
    jsave(root, snap, result)
    jsave(root, P["hist"] / "ids.json", ids)
    render(root, result)
    st = result["stats"]
    print(f"final: {st['open']} open {st['by_severity']}, {st['new']} new, {len(resolved)} resolved, "
          f"{len(carried)} carried/unconfirmed, {len(dropped)} dropped by verifier, {len(rejected)} rejected")
    for w in warnings:
        print(f"warning: {w}")
    print("wrote .devsecops/out/{findings.json, REPORT.md, report.html, findings.sarif}")


def measured_coverage(root: Path, prefixes: list) -> dict:
    """Share of in-scope source files that kit review agents actually opened (from the trace hook), not self-reported."""
    trace = paths(root)["out"] / "trace.jsonl"
    if not trace.exists():
        return {"available": False, "note": "trace hook not active for this run"}
    from plan import CODE_EXT
    from scan import EXAMPLE_PATH, list_files, load_config
    cfg, _ = load_config(root)
    files, _ = list_files(root, cfg["exclude"])
    src = {p.relative_to(root).as_posix() for p in files if p.suffix.lower() in CODE_EXT}
    src = {f for f in src if not EXAMPLE_PATH.search(f) and in_scope({"location": {"file": f}}, prefixes)}
    opened, by_agent = set(), {}
    rr = str(root.resolve()).replace("\\", "/").lower()
    for line in trace.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("tool") != "Read" or not str(rec.get("agent", "")).startswith("devsecops:"):
            continue
        pth = str(rec.get("path", "")).replace("\\", "/")
        rel = pth[len(rr) + 1:] if pth.lower().startswith(rr + "/") else npath(pth)
        if rel in src:
            opened.add(rel)
            by_agent.setdefault(rec["agent"].split(":")[-1], set()).add(rel)
    pct = round(100 * len(opened) / len(src), 1) if src else 0.0
    return {"available": True, "source_files": len(src), "opened": len(opened), "percent": pct,
            "by_agent": {k: len(v) for k, v in sorted(by_agent.items())},
            "not_opened": sorted(src - opened)[:40]}


def optional_coverage(P: dict, scan: dict) -> list:
    """Optional modules (DAST, CodeQL) always appear in coverage: run, or explicitly not run and why."""
    items = []
    d = jload(P["out"] / "dast.json", None)
    if not isinstance(d, dict):
        items.append({"area": "runtime testing (DAST)", "status": "not_checked", "notes": "optional module disabled (config.json dast.enabled)"})
    elif d.get("status") != "run":
        items.append({"area": "runtime testing (DAST)", "status": "not_checked", "notes": "; ".join(d.get("reasons", []))[:300]})
    else:
        t = d.get("totals", {})
        tg = ", ".join(f"{x.get('name')}({x.get('environment')})={x.get('status')}" for x in d.get("targets", []))
        items.append({"area": "runtime testing (DAST)", "status": "checked" if "reachable" in tg else "not_checked",
                      "notes": f"{t.get('PASS', 0)} PASS · {t.get('FAIL', 0)} FAIL · {t.get('NOT_VERIFIABLE', 0)} not verifiable · targets: {tg}"[:300]})
    if "codeql" not in (scan.get("tools_run") or []):
        why = (scan.get("tools_skipped") or {}).get("codeql") or ("not installed" if "codeql" in (scan.get("tools_missing") or {}) else "optional, not enabled")
        items.append({"area": "deep dataflow SAST (CodeQL)", "status": "not_checked", "notes": str(why)[:200]})
    return items


def merge_coverage(items: list, scan: dict) -> list:
    rank = {"checked": 0, "partial": 1, "not_applicable": 2, "not_checked": 3}
    out = {}
    for c in items:
        a = s(c.get("area"), 120).strip()
        st = s(c.get("status"), 20)
        st = st if st in rank else "partial"
        if a and (a.lower() not in out or rank[st] < rank[out[a.lower()]["status"]]):
            out[a.lower()] = {"area": a, "status": st, "notes": s(c.get("notes"), 300)}
    for t, hint in (scan.get("tools_missing") or {}).items():
        out.setdefault(f"tool:{t}", {"area": f"scanner: {t}", "status": "not_checked", "notes": f"not installed — {hint}"})
    for t, why in (scan.get("tools_skipped") or {}).items():
        out.setdefault(f"tool:{t}", {"area": f"scanner: {t}", "status": "not_applicable" if "no " in s(why) else "not_checked", "notes": s(why, 200)})
    for t, why in (scan.get("tools_failed") or {}).items():
        out[f"tool:{t}"] = {"area": f"scanner: {t}", "status": "not_checked", "notes": f"FAILED: {s(why, 200)}"}
    return sorted(out.values(), key=lambda c: (rank.get(c["status"], 9), c["area"]))


def dedupe_q(qs):
    seen, out = set(), []
    for q in qs:
        k = ws(s(q.get("question"))).lower()[:80]
        if k and k not in seen:
            seen.add(k)
            out.append({"question": s(q.get("question"), 400), "why_it_matters": s(q.get("why_it_matters"), 400),
                        "owner": s(q.get("owner"), 80)})
    return out


def stats(findings, rejected, resolved, dropped):
    open_ = [f for f in findings if f["status"] == "open"]
    by = {x: sum(1 for f in open_ if f["severity"] == x) for x in SEV}
    return {"open": len(open_), "by_severity": {k: v for k, v in by.items() if v},
            "accepted": sum(1 for f in findings if f["status"] == "accepted"),
            "false_positive": sum(1 for f in findings if f["status"] == "false-positive"),
            "new": sum(1 for f in open_ if f.get("trend") == "new"),
            "auto_promoted": sum(1 for f in open_ if f.get("auto_promoted")),
            "resolved": len(resolved), "rejected": len(rejected), "dropped_by_verifier": len(dropped)}


# ---------------------------------------------------------------- rendering
def render(root: Path, r: dict):
    out = paths(root)["out"]
    av = jload(out / "asvs.json", None)
    if isinstance(av, dict) and av.get("requirements"):
        r = {**r, "asvs_posture": av}
    sd = jload(out / "ssdf.json", None)
    if isinstance(sd, dict) and sd.get("totals"):
        r = {**r, "ssdf_posture": sd}
    std = [x for x in (jload(q, None) for q in sorted(out.glob("std-*.json")) if not q.name.endswith("-plan.json"))
           if isinstance(x, dict) and x.get("pack") and isinstance(x.get("requirements"), list) and isinstance(x.get("by_group"), dict)]
    if std:
        r = {**r, "standards_posture": std}
    tsave(root, out / "REPORT.md", render_md(r))
    tsave(root, out / "report.html", render_html(r))
    jsave(root, out / "findings.sarif", render_sarif(r))


def std_tags(f: dict, esc) -> str:
    """' · pci-sss SO08-1.1, …' for each external-standard tag of a finding (esc = the output format's escaper)."""
    tags = f.get("standards") if isinstance(f.get("standards"), dict) else {}
    return "".join(f" · {esc(k)} {esc(', '.join(map(str, v)))}" for k, v in sorted(tags.items()) if isinstance(v, list))


def loc_str(f) -> str:
    l = f.get("location", {})
    x = l.get("file", "?")
    if l.get("line"):
        x += f":{l['line']}"
    if l.get("symbol"):
        x += f" ({l['symbol']})"
    return x


MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!<>|~])")


def md(t) -> str:
    return MD_SPECIAL.sub(r"\\\1", s(t)).replace("\n", " ")


def md_code(t) -> str:
    t = s(t).replace("\n", " ")
    ticks = max([len(m) for m in re.findall(r"`+", t)] + [0]) + 1
    pad = " " if t.startswith("`") or t.endswith("`") else ""
    return f"{'`' * ticks}{pad}{t}{pad}{'`' * ticks}"


def md_fence(t) -> str:
    t = s(t).rstrip()
    ticks = max([len(m) for m in re.findall(r"`{3,}", t)] + [2]) + 1
    return f"{'`' * ticks}\n{t}\n{'`' * ticks}"


def render_md(r: dict) -> str:
    m, sm, st = r["meta"], r.get("summary", {}), r["stats"]
    L = [f"# Security Assessment — {md(m['project'])}", "",
         f"Run {md_code(m['run_id'])} · scope: {md(m['scope'])} · kit {md(m['kit_version'])}"
         + (f" · compared with {md_code(m['previous_run'])}" if m.get("previous_run") else ""), ""]
    if m.get("warnings"):
        L += ["> **Warnings:**"] + [f"> - {md(w)}" for w in m["warnings"]] + [""]
    L += ["## Executive summary", ""]
    if sm.get("posture"):
        L += [md(sm["posture"]), ""]
    L += ["| Critical | High | Medium | Low | Info | New | Resolved | Accepted |", "|---|---|---|---|---|---|---|---|",
          "| " + " | ".join(str(st["by_severity"].get(x, 0)) for x in SEV)
          + f" | {st['new']} | {st['resolved']} | {st['accepted']} |", ""]
    if sm.get("top_risks"):
        L += ["**Top risks**", ""] + [f"{i}. {md(t)}" for i, t in enumerate(sm["top_risks"], 1)] + [""]
    if sm.get("strengths"):
        L += ["**Strengths observed**", ""] + [f"- {md(t)}" for t in sm["strengths"]] + [""]
    open_ = [f for f in r["findings"] if f["status"] == "open"]
    if open_:
        L += ["## Remediation plan", "", "Ordered by severity, then effort (quick wins first within a severity).", "",
              "| # | ID | Sev | Title | Effort | Location | Trend |", "|---|---|---|---|---|---|---|"]
        for i, f in enumerate(open_, 1):
            L.append(f"| {i} | {md(f['id'])} | {md(f['severity'])} | {md(f['title'])} | {md(f['remediation'].get('effort'))} "
                     f"| {md_code(loc_str(f))} | {md(f.get('trend', ''))} |")
        L.append("")
    mc = m.get("measured_coverage") or {}
    L += ["## Coverage", "", "What this run did and did not examine. Areas not checked are **unknown**, not safe.", ""]
    if mc.get("available"):
        L += [f"**Measured:** review agents opened **{mc['opened']} of {mc['source_files']} source files "
              f"({mc['percent']}%)** in scope · by agent: {md(json.dumps(mc.get('by_agent', {})))}", ""]
        if mc.get("not_opened"):
            L += ["Not opened by any reviewer: " + ", ".join(md_code(x) for x in mc["not_opened"][:20])
                  + (" …" if len(mc["not_opened"]) > 20 else ""), ""]
    L += [
          "| Area | Status | Notes |", "|---|---|---|"]
    L += [f"| {md(c['area'])} | {md(c['status'])} | {md(c.get('notes', ''))} |" for c in r.get("coverage", [])]
    sd = r.get("ssdf_posture")
    if sd:
        L += ["", f"## Supply-chain & SSDF posture ({md(sd['catalog'])})", "", md(sd["headline"]), ""]
        if sd.get("fails"):
            L += ["| Rule | Severity | Control | Why it failed | Suggested fix |", "|---|---|---|---|---|"]
            L += [f"| {md(x['rule_id'])} | {md(x['severity'])} | {md(x['title'])} | {md(x['reasoning'])} | {md(x['fix'])} |"
                  for x in sd["fails"]]
        L += ["", f"Full per-rule evidence (schema `references/ssdf/schema/report.schema.json`): `.devsecops/out/ssdf-report.json` · {md(sd['api'])}."]
    av = r.get("asvs_posture")
    if av:
        L += ["", f"## ASVS posture ({md(av['standard'])}, target L{av['target_level']})", "", md(av["summary"]), "",
              "| Chapter | PASS | FAIL | Manual evidence | Not verifiable | N/A |", "|---|---|---|---|---|---|"]
        for ch, c in av["by_chapter"].items():
            L.append(f"| {md(ch)} | {c['PASS']} | {c['FAIL']} | {c['MANUAL_REVIEW']} | {c['NOT_VERIFIABLE']} | {c['NOT_APPLICABLE']} |")
        fails = [q for q in av["requirements"] if q["verdict"] == "FAIL"]
        if fails:
            L += ["", "**Failed requirements**", ""]
            L += [f"- **{md(q['id'])}** [L{q['level']}] {md(q['note'])}" for q in fails]
        L += ["", "Requirement-level detail (text, evidence, search trail): `.devsecops/out/asvs.json`."]
    for sp in r.get("standards_posture", []):
        L += ["", f"## {md(sp.get('standard'))} posture (gates: {md(', '.join(map(str, sp.get('gates', []))))})", "",
              md(sp.get("summary")), "", "| Group | PASS | FAIL | Manual evidence | Not verifiable | N/A |", "|---|---|---|---|---|---|"]
        for g, c in sp["by_group"].items():
            L.append(f"| {md(g)} | " + " | ".join(str(to_int(c.get(k))) for k in
                                                  ("PASS", "FAIL", "MANUAL_REVIEW", "NOT_VERIFIABLE", "NOT_APPLICABLE")) + " |")
        fails = [q for q in sp["requirements"] if isinstance(q, dict) and q.get("verdict") == "FAIL"]
        if fails:
            L += ["", "**Failed requirements**", ""] + [f"- **{md(q.get('id'))}** {md(q.get('note'))}" for q in fails]
        conf = [q for q in sp["requirements"] if isinstance(q, dict) and q.get("conflict")]
        if conf:
            L += ["", "**Conflicts with equivalent requirements (review the crosswalk or the verdicts)**", ""]
            L += [f"- **{md(q.get('id'))}** {md(q.get('conflict'))}" for q in conf]
        L += ["", f"Requirement-level detail: `.devsecops/out/std-{md(sp['pack'])}.json` · manual evidence for a GRC tool: "
                  f"`standards.py export {md(sp['pack'])}` · audit import for CISO Assistant: "
                  f"`standards.py export {md(sp['pack'])} --grc ciso`."]
    L += ["", "## Findings", ""]
    for f in r["findings"]:
        L += [f"### {md(f['id'])} · {md(f['severity'].upper())} · {md(f['title'])}", "",
              f"- **Status:** {md(f['status'])} · **Confidence:** {md(f['confidence'])} · **Type:** {md(f['type'])} / {md(f['category'])}"
              + (f" · {md(f['cwe'])}" if f.get("cwe") else "") + (f" · {md(f['owasp'])}" if f.get("owasp") else "")
              + (f" · ASVS {md(', '.join(f['asvs']))}" if f.get("asvs") else "")
              + std_tags(f, md)
              + (" · **auto-promoted from scanner**" if f.get("auto_promoted") else ""),
              f"- **Location:** {md_code(loc_str(f))} · **Trend:** {md(f.get('trend', ''))}",
              f"- **Severity rationale:** {md(f['severity_rationale'])}", "", f"**Impact.** {md(f['impact'])}", ""]
        if f.get("exploit_scenario"):
            L += [f"**Exploit scenario.** {md(f['exploit_scenario'])}", ""]
        L += ["**Evidence**", ""]
        for e in f["evidence"]:
            if e.get("snippet"):
                L += [md_code(f"{e.get('file')}:{e.get('line', '')}"), "", md_fence(e["snippet"]), ""]
            elif e.get("tool"):
                L += [f"- {md(e['tool'])} {md_code(e.get('cid', ''))}: {md(e.get('output', ''))}"]
        rem = f["remediation"]
        L += ["", f"**Fix ({md(rem.get('effort'))}).** {md(rem.get('summary'))}", ""]
        L += [f"{i}. {md(x)}" for i, x in enumerate(rem.get("steps", []), 1)]
        L += ["", f"**Regression test.** {md(f['test'])}", ""]
        for k, label in (("verification", "Verifier"), ("agent_dismissal", "Agent dismissal (overridden)")):
            if f.get(k):
                L += [f"_{label}: {md(f[k])}_", ""]
        if f.get("decision"):
            d = f["decision"]
            L += [f"_Decision: {md(f['status'])} by {md(d['owner'])} until {md(d['expires'])} — {md(d['reason'])}_", ""]
    if r.get("resolved_since_last_run"):
        L += ["## Resolved since last run", "", "Evidence no longer present in the code."]
        L += [f"- {md(x['id'])} ({md(x['severity'])}) {md(x['title'])}" for x in r["resolved_since_last_run"]] + [""]
    if r.get("open_questions"):
        L += ["## Open questions (need a human decision)", ""]
        L += [f"- **{md(q['question'])}**" + (f" — {md(q['why_it_matters'])}" if q.get("why_it_matters") else "")
              + (f" _(owner: {md(q['owner'])})_" if q.get("owner") else "") for q in r["open_questions"]] + [""]
    if r.get("dropped_by_verifier"):
        L += ["## Appendix A — dropped by verifier (with verified counter-evidence)", ""]
        for x in r["dropped_by_verifier"]:
            L += [f"- {md(x['title'])} ({md(x['severity'])}) — {md(x['reason'])}"]
            for e in x.get("counter_evidence", []):
                L += ["", md_code(f"{e['file']}:{e['line']}"), "", md_fence(e["snippet"]), ""]
        L.append("")
    if r.get("dismissed_candidates"):
        L += ["## Appendix B — scanner candidates dismissed by agents", ""]
        L += [f"- {md(d['cid'])} by {md(d['by'])}: {md(d['reason'])}" for d in r["dismissed_candidates"]] + [""]
    if r.get("rejected"):
        L += ["## Appendix C — rejected by mechanical checks", "",
              "Raised by an agent but failing evidence/schema validation (possible hallucinations).", ""]
        L += [f"- {md(x['title'])} — {md(x['reason'])}" for x in r["rejected"]] + [""]
    mf = m.get("manifest") or {}
    L += ["## Run manifest", "", f"- git: {md_code(mf.get('git_head', 'n/a'))} · python {md(mf.get('python', ''))} · {md(mf.get('os', ''))}",
          f"- tools: {md(', '.join(f'{k} {v}' for k, v in (mf.get('tool_versions') or {}).items()) or 'none')}",
          f"- input hashes: {md(json.dumps(mf.get('input_hashes', {})))}",
          f"- previous snapshot sha256: {md_code(m.get('prev_snapshot_sha256') or 'none')}", "", "---",
          "Generated by the DevSecOps kit. Findings are evidence-checked against source; absence of a finding is not "
          "proof of security. This report is decision support, not compliance evidence. Risk acceptance and business "
          "rules require human approval."]
    return "\n".join(L) + "\n"


HTML_SCRIPT = ("document.getElementById('flt').addEventListener('click',function(ev){var b=ev.target.closest('button');if(!b)return;"
               "document.querySelectorAll('#flt button').forEach(function(x){x.classList.toggle('on',x===b)});var v=b.dataset.v;"
               "document.querySelectorAll('.f').forEach(function(f){f.style.display=(v==='all'||f.dataset.sev===v||"
               "(v==='open'&&f.dataset.status==='open'))?'':'none'})});")


def render_html(r: dict) -> str:
    e = lambda x: html.escape(s(x), quote=True)  # noqa: E731
    m, sm, st = r["meta"], r.get("summary", {}), r["stats"]
    script_hash = base64.b64encode(hashlib.sha256(HTML_SCRIPT.encode()).digest()).decode()
    csp = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'; img-src 'none'; base-uri 'none'; form-action 'none'"
    cards = "".join(f'<div class="kpi {e(x)}"><b>{st["by_severity"].get(x, 0)}</b><span>{e(x)}</span></div>' for x in SEV)
    cards += f'<div class="kpi"><b>{st["new"]}</b><span>new</span></div><div class="kpi"><b>{st["resolved"]}</b><span>resolved</span></div>'
    rows = []
    for f in r["findings"]:
        ev = "".join(
            f'<div class="ev"><code>{e(x.get("file"))}:{e(x.get("line"))}</code><pre>{e(x["snippet"])}</pre></div>'
            if x.get("snippet") else f'<div class="ev"><code>{e(x.get("tool"))} {e(x.get("cid"))}</code> {e(x.get("output"))}</div>'
            for x in f["evidence"])
        steps = "".join(f"<li>{e(x)}</li>" for x in f["remediation"].get("steps", []))
        sev = f["severity"] if f["severity"] in SEV else "critical"
        extra = "".join(f'<p class="note">{e(lbl)}: {e(f[k])}</p>' for k, lbl in
                        (("verification", "Verifier"), ("agent_dismissal", "Agent dismissal (overridden)")) if f.get(k))
        if f.get("decision"):
            extra += f'<p class="note">Decision: {e(f["status"])} by {e(f["decision"]["owner"])} until {e(f["decision"]["expires"])} — {e(f["decision"]["reason"])}</p>'
        rows.append(f'''<details class="f" data-sev="{e(sev)}" data-status="{e(f["status"])}">
<summary><span class="sev {e(sev)}">{e(sev)}</span><span class="id">{e(f["id"])}</span><span class="t">{e(f["title"])}</span>
<span class="meta">{e(f["category"])} · {e(f["confidence"])} · {e(f.get("trend"))} · {e(f["status"])}{" · scanner" if f.get("auto_promoted") else ""}{(" · ASVS " + e(", ".join(f["asvs"]))) if f.get("asvs") else ""}{std_tags(f, e)}</span></summary>
<div class="body"><p class="loc"><code>{e(loc_str(f))}</code>{(" · " + e(f["cwe"])) if f.get("cwe") else ""}{(" · " + e(f["owasp"])) if f.get("owasp") else ""}</p>
<p><b>Impact.</b> {e(f["impact"])}</p>{f"<p><b>Exploit scenario.</b> {e(f['exploit_scenario'])}</p>" if f.get("exploit_scenario") else ""}
<p><b>Why {e(sev)}.</b> {e(f["severity_rationale"])}</p><h4>Evidence</h4>{ev}
<h4>Fix · effort {e(f["remediation"].get("effort"))}</h4><p>{e(f["remediation"].get("summary"))}</p><ol>{steps}</ol>
<h4>Regression test</h4><p>{e(f["test"])}</p>{extra}</div></details>''')
    cov = "".join(f'<tr><td>{e(c["area"])}</td><td><span class="cov {e(c["status"])}">{e(c["status"])}</span></td><td>{e(c.get("notes"))}</td></tr>'
                  for c in r.get("coverage", []))
    qs = "".join(f'<li><b>{e(q["question"])}</b>{(" — " + e(q["why_it_matters"])) if q.get("why_it_matters") else ""}</li>' for q in r.get("open_questions", []))
    risks = "".join(f"<li>{e(t)}</li>" for t in sm.get("top_risks", []))
    warn = "".join(f"<li>{e(w)}</li>" for w in m.get("warnings", []))
    appx = "".join(f'<li>{e(x["title"])} — <span class="muted">{e(x["reason"])}</span></li>' for x in r.get("rejected", []))
    drop = "".join(f'<li>{e(x["title"])} ({e(x["severity"])}) — {e(x["reason"])}</li>' for x in r.get("dropped_by_verifier", []))
    dism = "".join(f'<li>{e(d["cid"])} by {e(d["by"])}: {e(d["reason"])}</li>' for d in r.get("dismissed_candidates", []))
    mf = m.get("manifest") or {}
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}"><meta name="referrer" content="no-referrer">
<title>Security Assessment</title><style>
:root{{--bg:#fafaf9;--fg:#1c1917;--mut:#78716c;--card:#fff;--bd:#e7e5e4;--crit:#b91c1c;--high:#c2410c;--med:#a16207;--low:#1d4ed8;--info:#57534e;--warn:#fef3c7}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0c0a09;--fg:#f5f5f4;--mut:#a8a29e;--card:#1c1917;--bd:#292524;--crit:#f87171;--high:#fb923c;--med:#facc15;--low:#60a5fa;--info:#a8a29e;--warn:#422006}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,sans-serif}}
main{{max-width:1040px;margin:0 auto;padding:24px 16px 64px}}h1{{font-size:26px;margin:0 0 4px}}h2{{font-size:18px;margin:32px 0 12px}}h4{{margin:16px 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut)}}
.muted,.sub{{color:var(--mut)}}.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(96px,1fr));gap:8px;margin:16px 0}}
.kpi{{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:10px 12px}}.kpi b{{display:block;font-size:24px}}.kpi span{{color:var(--mut);font-size:12px;text-transform:uppercase}}
.kpi.critical b{{color:var(--crit)}}.kpi.high b{{color:var(--high)}}.kpi.medium b{{color:var(--med)}}.kpi.low b{{color:var(--low)}}
.panel{{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:14px 18px}}.warn{{background:var(--warn)}}
.filters{{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}}.filters button{{border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:999px;padding:4px 12px;cursor:pointer;font:inherit;font-size:13px}}.filters button.on{{background:var(--fg);color:var(--bg)}}
.f{{background:var(--card);border:1px solid var(--bd);border-radius:10px;margin:8px 0}}.f summary{{display:flex;gap:10px;align-items:baseline;padding:10px 14px;cursor:pointer;flex-wrap:wrap}}
.sev{{font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:6px;color:#fff}}.sev.critical{{background:var(--crit)}}.sev.high{{background:var(--high)}}.sev.medium{{background:var(--med)}}.sev.low{{background:var(--low)}}.sev.info{{background:var(--info)}}
.id{{font-family:ui-monospace,monospace;font-size:12px;color:var(--mut)}}.t{{font-weight:600;flex:1;min-width:200px}}.meta{{font-size:12px;color:var(--mut)}}
.body{{padding:0 16px 14px;border-top:1px solid var(--bd)}}pre{{background:var(--bg);border:1px solid var(--bd);border-radius:8px;padding:10px;overflow-x:auto;font-size:13px;margin:4px 0 10px;white-space:pre}}
code{{font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}}table{{width:100%;border-collapse:collapse;font-size:14px}}td,th{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--bd);vertical-align:top}}
.cov{{font-size:12px;padding:1px 8px;border-radius:6px;border:1px solid var(--bd)}}.cov.not_checked{{color:var(--crit)}}.cov.partial{{color:var(--med)}}.note{{color:var(--mut);font-style:italic}}.tablewrap{{overflow-x:auto}}</style></head><body><main>
<h1>Security Assessment — {e(m["project"])}</h1><div class="sub">Run {e(m["run_id"])} · scope {e(m["scope"])} · kit {e(m["kit_version"])}{(" · vs " + e(m["previous_run"])) if m.get("previous_run") else ""}</div>
{f'<div class="panel warn"><b>Warnings</b><ul>{warn}</ul></div>' if warn else ""}
<div class="kpis">{cards}</div>
{('<div class="panel"><p>' + e(sm["posture"]) + "</p>" + (f"<b>Top risks</b><ol>{risks}</ol>" if risks else "") + "</div>") if sm.get("posture") else ""}
{ssdf_html(r, e)}{asvs_html(r, e)}{standards_html(r, e)}<h2>Findings</h2><div class="filters" id="flt"><button class="on" data-v="all">All</button>{"".join(f'<button data-v="{x}">{x}</button>' for x in SEV)}<button data-v="open">Open only</button></div>
<div id="list">{"".join(rows) or '<p class="muted">No verified findings.</p>'}</div>
<h2>Coverage</h2>{('<div class="panel"><b>Measured:</b> review agents opened ' + e(m.get("measured_coverage", {}).get("opened")) + " of " + e(m.get("measured_coverage", {}).get("source_files")) + " source files (" + e(m.get("measured_coverage", {}).get("percent")) + "%)</div>") if (m.get("measured_coverage") or {}).get("available") else ""}<div class="panel tablewrap"><table><tr><th>Area</th><th>Status</th><th>Notes</th></tr>{cov}</table></div>
{f'<h2>Open questions</h2><div class="panel"><ul>{qs}</ul></div>' if qs else ""}
{f'<h2>Dropped by verifier</h2><div class="panel"><ul>{drop}</ul></div>' if drop else ""}
{f'<h2>Scanner candidates dismissed by agents</h2><div class="panel"><ul>{dism}</ul></div>' if dism else ""}
{f'<h2>Rejected by mechanical checks</h2><div class="panel"><ul>{appx}</ul></div>' if appx else ""}
<h2>Run manifest</h2><div class="panel"><p class="muted">git {e(mf.get("git_head", "n/a"))} · tools: {e(", ".join(f"{k} {v}" for k, v in (mf.get("tool_versions") or {}).items()))}<br>prev snapshot sha256: {e(m.get("prev_snapshot_sha256") or "none")}</p></div>
<p class="muted" style="margin-top:32px">Decision support, not compliance evidence. Absence of a finding is not proof of security. Risk acceptance requires human approval.</p>
</main><script>{HTML_SCRIPT}</script></body></html>'''


def ssdf_html(r: dict, e) -> str:
    sd = r.get("ssdf_posture")
    if not sd:
        return ""
    rows = "".join(f"<tr><td>{e(x['rule_id'])}</td><td>{e(x['severity'])}</td><td>{e(x['title'])}</td><td>{e(x['reasoning'])}</td></tr>"
                   for x in sd.get("fails", []))
    return (f'<h2>Supply-chain &amp; SSDF posture</h2><div class="panel tablewrap"><p>{e(sd["headline"])}</p>'
            + (f"<table><tr><th>Rule</th><th>Severity</th><th>Control</th><th>Why it failed</th></tr>{rows}</table>" if rows else "")
            + f'<p class="muted">{e(sd["catalog"])} · {e(sd["api"])}</p></div>')


def asvs_html(r: dict, e) -> str:
    av = r.get("asvs_posture")
    if not av:
        return ""
    rows = "".join(f"<tr><td>{e(ch)}</td><td>{c['PASS']}</td><td>{c['FAIL']}</td><td>{c['MANUAL_REVIEW']}</td>"
                   f"<td>{c['NOT_VERIFIABLE']}</td><td>{c['NOT_APPLICABLE']}</td></tr>" for ch, c in av["by_chapter"].items())
    fails = "".join(f"<li><b>{e(q['id'])}</b> [L{q['level']}] {e(q['note'])}</li>" for q in av["requirements"] if q["verdict"] == "FAIL")
    return (f'<h2>ASVS posture — {e(av["standard"])} L{e(av["target_level"])}</h2><div class="panel tablewrap"><p>{e(av["summary"])}</p>'
            f'<table><tr><th>Chapter</th><th>PASS</th><th>FAIL</th><th>Manual</th><th>Not verifiable</th><th>N/A</th></tr>{rows}</table>'
            + (f"<b>Failed requirements</b><ul>{fails}</ul>" if fails else "") + "</div>")


def standards_html(r: dict, e) -> str:
    html = ""
    keys = ("PASS", "FAIL", "MANUAL_REVIEW", "NOT_VERIFIABLE", "NOT_APPLICABLE")
    for sp in r.get("standards_posture", []):
        rows = "".join(f"<tr><td>{e(g)}</td>" + "".join(f"<td>{to_int(c.get(k))}</td>" for k in keys) + "</tr>"
                       for g, c in sp["by_group"].items() if isinstance(c, dict))
        fails = "".join(f"<li><b>{e(q.get('id'))}</b> {e(q.get('note'))}</li>" for q in sp["requirements"]
                        if isinstance(q, dict) and q.get("verdict") == "FAIL")
        conf = "".join(f"<li><b>{e(q.get('id'))}</b> {e(q.get('conflict'))}</li>" for q in sp["requirements"]
                       if isinstance(q, dict) and q.get("conflict"))
        html += (f'<h2>{e(sp.get("standard"))} posture</h2><div class="panel tablewrap"><p>{e(sp.get("summary"))}</p>'
                 f'<table><tr><th>Group</th><th>PASS</th><th>FAIL</th><th>Manual</th><th>Not verifiable</th><th>N/A</th></tr>{rows}</table>'
                 + (f"<b>Failed requirements</b><ul>{fails}</ul>" if fails else "")
                 + (f"<b>Conflicts with equivalent requirements</b><ul>{conf}</ul>" if conf else "") + "</div>")
    return html


def render_sarif(r: dict) -> dict:
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    sec = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
    rules, results = {}, []
    for f in r["findings"]:
        sev = f["severity"] if f["severity"] in SEV else "critical"
        rid = s(f["id"], 20)
        rules[rid] = {"id": rid, "name": slug(f["title"]) or rid, "shortDescription": {"text": s(f["title"], 200)},
                      "help": {"text": s(f["remediation"].get("summary"), 1000)},
                      "properties": {"security-severity": sec[sev], "tags": [x for x in (f.get("cwe"), f["category"]) if x]}}
        loc = f.get("location", {})
        res = {"ruleId": rid, "level": lvl[sev], "message": {"text": s(f"{f['title']}: {f['impact']}", 2000)},
               "partialFingerprints": {"dsoFingerprint/v1": f["fingerprint"]}}
        if loc.get("file") and not loc["file"].startswith("../"):
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": loc["file"], "uriBaseId": "%SRCROOT%"},
                                                      "region": {"startLine": max(1, to_int(loc.get("line")))}}}]
        if f["status"] != "open":
            d = f.get("decision") or {}
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": s(f"{f['status']} by {d.get('owner', '?')} until {d.get('expires', '?')}: {d.get('reason', '')}", 1000)}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "devsecops-kit", "version": KIT_VERSION, "rules": list(rules.values())}},
                      "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///"}}, "results": results}]}


# ---------------------------------------------------------------- render / gate
AREA_CATEGORY = [("authz", r"authz|authori[sz]|access|bola|idor|role|ownership|scop|tenan|maker|checker|approv"),
                 ("authn", r"authn|authent|session|token|jwt|login|cookie|csrf"),
                 ("injection", r"inject|sql|xss|ssrf|deserial|command"), ("crypto", r"crypt|hash|pin|pan|hsm|key"),
                 ("logging-audit", r"audit|log"), ("business-logic", r"idempot|race|concurren|reversal|money|transfer|business"),
                 ("secrets", r"secret|credential|\.env"), ("supply-chain", r"depend|supply|sbom|package"),
                 ("ci-cd", r"ci|pipeline|deploy|workflow|action"), ("config", r"config|header|cors|debug"),
                 ("availability", r"rate|limit|dos|availab"), ("data-protection", r"pii|data|exposure|privacy")]


def derived_strengths(r: dict) -> list:
    """Strengths = areas a reviewer marked 'checked' that no open medium+ finding contradicts (engine-derived, not LLM)."""
    open_cats = {f.get("category") for f in r.get("findings", []) if f.get("status") == "open"
                 and SEV_RANK.get(f.get("severity"), 0) <= SEV_RANK["medium"]}
    out = []
    for c in r.get("coverage", []):
        if c.get("status") != "checked" or c.get("area", "").startswith("scanner:"):
            continue
        area = c.get("area", "").lower()
        cats = {cat for cat, rx in AREA_CATEGORY if re.search(rx, area)}
        if cats & open_cats:
            continue
        out.append(f"{c['area']}: {c.get('notes', '')}".strip(": ")[:300])
    return out[:6]


def cmd_render(root: Path):
    P = paths(root)
    r = jload(P["final"], None)
    if not isinstance(r, dict):
        sys.exit("no findings.json; run an assessment first")
    sp = jload(P["parts"] / "_summary.json", {}) or {}
    if isinstance(sp, dict) and sp:
        ids = {f.get("id") for f in r.get("findings", [])}
        risks = []
        for x in (sp.get("top_risks") or [])[:5]:  # a top risk must cite at least one real finding, and no fake ones
            cited = set(re.findall(r"DSO-\d{3,}", s(x)))
            if cited and cited <= ids:
                risks.append(redact(s(x, 400)))
        r["summary"] = {"posture": redact(s(sp.get("posture"), 1200)), "top_risks": risks,
                        "strengths": derived_strengths(r)}
        jsave(root, P["final"], r)  # history snapshots are never modified
    render(root, r)
    print("rendered .devsecops/out/{REPORT.md, report.html, findings.sarif}")


def cmd_gate(root: Path, fail_on: str, strict: bool):
    P = paths(root)
    r = jload(P["final"], None)
    if not isinstance(r, dict):
        print("gate: FAIL (no findings.json; run an assessment first)")
        sys.exit(1)
    lim = SEV_RANK[fail_on]
    hits = [f for f in r.get("findings", []) if f.get("status") == "open" and SEV_RANK.get(f.get("severity"), 0) <= lim]
    suppressed = [f for f in r.get("findings", []) if f.get("status") != "open" and SEV_RANK.get(f.get("severity"), 0) <= 1]
    for f in hits:
        print(f"BLOCKING {f.get('id')} {f.get('severity')} {f.get('title')} @ {loc_str(f)}")
    for f in suppressed:
        print(f"suppressed by decision: {f.get('id')} {f.get('severity')} {f.get('title')} ({(f.get('decision') or {}).get('owner', '?')})")
    warns = r.get("meta", {}).get("warnings", [])
    for w in warns:
        print(f"warning: {w}")
    fail = bool(hits) or (strict and bool(warns))
    print(f"gate fail_on={fail_on}{' strict' if strict else ''}: {'FAIL' if fail else 'PASS'} ({len(hits)} blocking, {len(warns)} warnings)")
    sys.exit(1 if fail else 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=["prepare", "finalize", "render", "gate"])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--scope", default="full", help="full, or comma-separated path prefixes")
    ap.add_argument("--fail-on", choices=SEV, default=None)
    ap.add_argument("--strict", action="store_true", help="gate also fails on warnings (disabled scanners, changed inputs...)")
    a = ap.parse_args()
    root = Path(a.project).resolve()
    if a.command == "prepare":
        scope = a.scope
        if scope.startswith("@"):  # one path per line (a long list does not fit a command line)
            listed = [x for x in Path(scope[1:]).read_text(encoding="utf-8").splitlines() if x.strip()]
            scope = ",".join(listed) or "__nothing_changed__"  # an empty scope would mean "full"
        cmd_prepare(root, scope)
    elif a.command == "finalize":
        cmd_finalize(root)
    elif a.command == "render":
        cmd_render(root)
    else:
        fo = a.fail_on or s((jload(paths(root)["config"], {}) or {}).get("fail_on")) or "high"
        cmd_gate(root, fo if fo in SEV else "high", a.strict)


if __name__ == "__main__":
    main()
