#!/usr/bin/env python3
"""Run available security scanners and normalize results into one compact candidates file.

Usage: python scan.py [project_dir] [--keep-intermediate]
Writes: <project>/.devsecops/out/scan/{raw tool files}, candidates.json, scan-summary.json (incl. run manifest)
Stdlib only. Missing tools are skipped and reported (coverage honesty), never faked.
Safety: never follows links out of the project, never runs binaries located inside the scanned tree, no shell=True.
"""
import datetime as dt
import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

KIT_VERSION = "0.2.0"
os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"  # Windows: never resolve executables from the CWD

DEFAULT_EXCLUDE = ["node_modules", ".venv", "venv", "dist", "build", ".git", ".devsecops", "__pycache__",
                   "coverage", ".next", "vendor", ".terraform", ".tox", ".mypy_cache", ".pytest_cache"]
MIN_CANDIDATES = 50
MAX_FILE_BYTES = 2_000_000

INSTALL_HINTS = {
    "gitleaks": "https://github.com/gitleaks/gitleaks (winget install gitleaks / brew install gitleaks)",
    "semgrep": "pip install semgrep",
    "bandit": "pip install bandit",
    "pip-audit": "pip install pip-audit",
    "npm-audit": "ships with Node.js/npm",
    "osv-scanner": "https://google.github.io/osv-scanner (winget install Google.OSVScanner / brew install osv-scanner)",
    "trivy": "https://trivy.dev (winget install AquaSecurity.Trivy / brew install trivy)",
}

# (rule, regex, severity). Value-capturing rules put the secret in group "v" so placeholders can be filtered.
SECRET_PATTERNS = [
    ("private-key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", "critical"),
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high"),
    ("aws-secret-key", r"(?i)aws_?secret_?access_?key\s*[:=]\s*['\"]?(?P<v>[A-Za-z0-9/+=]{40})", "critical"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "high"),
    ("github-pat", r"\bgithub_pat_[A-Za-z0-9_]{60,}\b", "high"),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}\b", "high"),
    ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "high"),
    ("stripe-live-key", r"\b[sr]k_live_[A-Za-z0-9]{20,}\b", "critical"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "high"),
    ("llm-api-key", r"\bsk-(?:proj-|ant-(?:api\d+-)?)?[A-Za-z0-9_-]{32,}\b", "high"),
    ("azure-storage-key", r"(?i)AccountKey=(?P<v>[A-Za-z0-9+/=]{60,})", "critical"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "medium"),
    ("url-credentials", r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:(?P<v>[^\s@/'\"]{3,})@[^\s'\"]+", "high"),
    ("conn-string-password", r"(?i)\b(?:password|pwd)\s*=\s*(?P<v>[^;\s'\"]{4,})\s*(?:;|$)", "high"),
    ("hardcoded-secret-assignment",
     r"(?i)(?:^|[^A-Za-z0-9])[\w.-]*(?:secret|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|auth[_-]?token|token|"
     r"client[_-]?secret|private[_-]?key)[\w.-]*['\"]?\s*[:=]\s*['\"]?(?P<v>[^'\"\s#,;)]{8,})", "medium"),
]
PLACEHOLDER_VALUE = re.compile(
    r"(?i)^(x+|\*+|\.+|changeme|change_me|example\w*|dummy\w*|placeholder|your[_-].*|<.*>|\$\{.*\}|\{\{.*\}\}|"
    r"%\w+%|\$\w+|null|none|true|false|undefined|password|secret|redacted|todo|tbd|os\.environ.*|process\.env.*|"
    r"env\(.*|getenv.*|config\[.*|settings\..*|[\w.]+\(.*|\{.*|f['\"].*)$")
# In source code an assignment only counts when the value is a quoted literal; unquoted values are identifiers.
CONFIG_EXT = {".env", ".ini", ".cfg", ".conf", ".properties", ".toml", ".yml", ".yaml", ".tfvars", ".local",
              ".production", ".development", ".staging", ".txt", ""}
QUOTED_ONLY_RULES = {"hardcoded-secret-assignment"}
EXAMPLE_PATH = re.compile(r"(?i)(^|/)(tests?|__tests__|spec|specs|fixtures?|examples?|samples?|mocks?|testdata)(/|$)"
                          r"|\.(example|sample|template|dist)$|_test\.\w+$|\.test\.\w+$|\.spec\.\w+$")
TEXT_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".java", ".kt", ".kts", ".scala",
            ".groovy", ".gradle", ".cs", ".vb", ".go", ".rb", ".php", ".rs", ".swift", ".dart", ".c", ".h", ".cc",
            ".cpp", ".hpp", ".m", ".r", ".pl", ".lua", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf",
            ".properties", ".xml", ".plist", ".tf", ".tfvars", ".tfstate", ".hcl", ".sh", ".bash", ".zsh", ".ps1",
            ".psm1", ".bat", ".cmd", ".sql", ".md", ".txt", ".config", ".env", ".local", ".production",
            ".development", ".staging", ".pem", ".key", ".crt", ".ipynb", ".html", ".htm", ".dockerfile", ""}


# ---------------------------------------------------------------- safety helpers

def is_link(p: Path) -> bool:
    try:
        return p.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(p))
    except OSError:
        return True


def safe_dir(p: Path, root: Path) -> Path:
    """Ensure p (to be created/written/deleted) has no link components between root and p and stays inside root."""
    rel = p.relative_to(root)
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.exists() and is_link(cur):
            sys.exit(f"refusing: {cur} is a symlink/junction (possible attack); remove it and rerun")
    p.mkdir(parents=True, exist_ok=True)
    if not p.resolve().is_relative_to(root.resolve()):
        sys.exit(f"refusing: {p} resolves outside the project")
    return p


def safe_unlink(p: Path, root: Path):
    if p.is_file() and not is_link(p) and p.resolve().is_relative_to(root.resolve()):
        p.unlink()


def resolve_bin(name: str, root: Path):
    """Absolute path of a tool from PATH, never from inside the scanned project."""
    p = shutil.which(name)
    if not p:
        return None
    rp = Path(p).resolve()
    if rp.is_relative_to(root.resolve()):
        print(f"warning: ignoring {name} found inside the scanned project ({rp})", file=sys.stderr)
        return None
    return str(rp)


def tool_argv(binary: str, args: list) -> list:
    if os.name == "nt" and binary.lower().endswith((".cmd", ".bat")):
        return [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", binary] + args
    return [binary] + args


def run(argv, cwd, timeout=900):
    try:
        env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")  # Windows cp1252 crashes some tools
        r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace", shell=False, env=env)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except OSError as e:
        return -1, "", str(e)


def tool_version(binary: str) -> str:
    for flag in ("--version", "version"):
        code, so, se = run(tool_argv(binary, [flag]), None, timeout=30)
        out = (so or se).strip().splitlines()
        if code == 0 and out:
            return out[0][:80]
    return "unknown"


# ---------------------------------------------------------------- config & files

def load_config(root: Path) -> tuple:
    cfg_path = root / ".devsecops" / "config.json"
    cfg, warnings = {}, []
    if cfg_path.exists():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if not isinstance(cfg, dict):
                raise ValueError("config must be an object")
        except (json.JSONDecodeError, ValueError) as e:
            warnings.append(f"invalid .devsecops/config.json ({e}); using defaults")
            cfg = {}
    user_ex = cfg.get("exclude") if isinstance(cfg.get("exclude"), list) else []
    cfg["exclude"] = sorted(set(DEFAULT_EXCLUDE) | {str(e).strip().strip("/") for e in user_ex if str(e).strip()})
    cfg["scanners"] = cfg.get("scanners") if isinstance(cfg.get("scanners"), dict) else {}
    cfg["semgrep_configs"] = cfg.get("semgrep_configs") or ["p/default"]
    try:
        mc = int(cfg.get("max_candidates", 400))
    except (TypeError, ValueError):
        mc = 400
    if mc < MIN_CANDIDATES:
        warnings.append(f"max_candidates={mc} below minimum; using {MIN_CANDIDATES}")
        mc = MIN_CANDIDATES
    cfg["max_candidates"] = mc
    for t in ("builtin-secrets", "gitleaks"):
        if cfg["scanners"].get(t) is False:
            warnings.append(f"secret scanner '{t}' disabled in config.json (coverage gap)")
    return cfg, warnings


def list_files(root: Path, exclude: list) -> tuple:
    """Walk once: no link following, loop-safe, name and path excludes. Returns (files, skipped_links)."""
    ex_names = {e for e in exclude if "/" not in e}
    ex_paths = [e for e in exclude if "/" in e]
    files, seen, skipped_links = [], set(), []
    for dp, dns, fns in os.walk(root, followlinks=False):
        try:
            st = os.stat(dp)
            key = (st.st_dev, st.st_ino)
        except OSError:
            dns[:] = []
            continue
        if key in seen and st.st_ino:
            dns[:] = []
            continue
        seen.add(key)
        rel_dir = Path(dp).relative_to(root).as_posix()
        keep = []
        for d in dns:
            full = Path(dp) / d
            rel = f"{rel_dir}/{d}".lstrip("./") if rel_dir != "." else d
            if d in ex_names or any(rel == x or rel.startswith(x + "/") for x in ex_paths):
                continue
            if is_link(full):
                skipped_links.append(rel)
                continue
            keep.append(d)
        dns[:] = keep
        for f in fns:
            full = Path(dp) / f
            if is_link(full):
                continue
            rel = full.relative_to(root).as_posix()
            if any(rel == x or rel.startswith(x + "/") for x in ex_paths):
                continue
            files.append(full)
    return files, skipped_links


def detect_stack(root: Path, files: list) -> dict:
    stack = {"python": False, "node": False, "docker": False, "terraform": False, "k8s": False,
             "ci": [], "languages": {}, "file_count": len(files), "manifests": [], "env_files": []}
    for p in files:
        name, ext = p.name.lower(), p.suffix.lower()
        rel = p.relative_to(root).as_posix()
        if ext:
            stack["languages"][ext] = stack["languages"].get(ext, 0) + 1
        if name in ("requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock", "setup.py", "poetry.lock", "uv.lock"):
            stack["python"] = True
            stack["manifests"].append(rel)
        if name in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"):
            stack["node"] = True
            stack["manifests"].append(rel)
        if name in ("go.mod", "go.sum", "cargo.lock", "gemfile.lock", "composer.lock", "pom.xml", "build.gradle",
                    "gradle.lockfile", "packages.lock.json", "pubspec.lock", "mix.lock"):
            stack["manifests"].append(rel)
        if name == "dockerfile" or name.endswith(".dockerfile") or name.startswith(("docker-compose", "compose.")):
            stack["docker"] = True
        if ext in (".tf", ".hcl"):
            stack["terraform"] = True
        if ext in (".yml", ".yaml") and ("/.github/workflows/" in "/" + rel or name in (".gitlab-ci.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml")):
            stack["ci"].append(rel)
        if name == "jenkinsfile":
            stack["ci"].append(rel)
        if ext in (".yml", ".yaml") and re.search(r"(^|/)(k8s|kubernetes|manifests|helm|charts)/", rel):
            stack["k8s"] = True
        if re.fullmatch(r"\.env([._-].+)?|\.envrc", p.name, re.I) and not re.search(r"\.(example|sample|template|dist)$", p.name, re.I):
            stack["env_files"].append(rel)
    stack["languages"] = dict(sorted(stack["languages"].items(), key=lambda kv: -kv[1])[:12])
    return stack


def norm_path(p: str, root: Path) -> str:
    p = str(p or "")
    if p.startswith("file:"):
        p = url2pathname(unquote(urlparse(p).path))
        if re.match(r"^[\\/][A-Za-z]:", p):
            p = p[1:]
    p = unquote(p).replace("\\", "/")
    pp = Path(p)
    if pp.is_absolute() or re.match(r"^[A-Za-z]:/", p):
        try:
            return Path(p).resolve().relative_to(root.resolve()).as_posix()
        except (ValueError, OSError):
            return Path(p).as_posix()
    while p.startswith("./"):
        p = p[2:]
    return str(PurePosixPath(p)) if p else p


class ToolOutputError(Exception):
    """A scanner produced missing/invalid output: it must be reported as failed, never as 'ran with 0 results'."""


def parse_sarif(path: Path, tool: str, root: Path) -> list:
    out = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
            raise ValueError("not a SARIF document")
    except (OSError, ValueError) as e:  # JSONDecodeError is a ValueError
        raise ToolOutputError(f"{tool}: invalid or empty SARIF output ({e})")
    for run_ in data.get("runs", []) or []:
        rules = {r.get("id"): r for r in ((run_.get("tool", {}).get("driver", {}) or {}).get("rules") or []) if isinstance(r, dict)}
        for res in run_.get("results", []) or []:
            rid = str(res.get("ruleId", ""))
            loc = ((res.get("locations") or [{}])[0] or {}).get("physicalLocation", {}) or {}
            file_ = norm_path(loc.get("artifactLocation", {}).get("uri", ""), root)
            try:
                line = int(loc.get("region", {}).get("startLine", 0) or 0)
            except (TypeError, ValueError):
                line = 0
            sev = sarif_severity(res, rules.get(rid, {}))
            msg = str((res.get("message", {}) or {}).get("text") or "").strip().replace("\n", " ")
            out.append(cand(tool, rid, sev, file_, line, msg))
    return out


def sarif_severity(res, rule) -> str:
    props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
    try:
        s = float(props.get("security-severity"))
        return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
    except (TypeError, ValueError):
        pass
    lvl = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level", "warning")
    return {"error": "high", "warning": "medium", "note": "low"}.get(lvl, "medium")


def cand(tool, rule, sev, file_, line, msg, deterministic=False):
    fp = hashlib.sha1(f"{tool}|{rule}|{file_}|{line}".encode()).hexdigest()[:12]
    return {"tool": tool, "rule": rule, "severity": sev, "file": file_, "line": line,
            "message": redact(msg)[:240], "fp": fp, "deterministic": deterministic}


def redact(s: str) -> str:
    for _, rx, _ in SECRET_PATTERNS:
        def _r(m):
            v = m.groupdict().get("v") if m.groupdict() else None
            target = v or m.group(0)
            return m.group(0).replace(target, target[:4] + "****") if target else m.group(0)
        s = re.sub(rx, _r, s)
    return s


# ---------------------------------------------------------------- scanners

def s_gitleaks(ctx):
    root, outdir, b = ctx["root"], ctx["outdir"], ctx["bin"]
    out = []
    rep = outdir / "gitleaks.sarif"
    run(tool_argv(b, ["dir", str(root), "--report-format", "sarif", "--report-path", str(rep), "--redact", "--no-banner", "--exit-code", "0"]), root)
    if not rep.exists():
        run(tool_argv(b, ["detect", "--no-git", "--source", str(root), "--report-format", "sarif", "--report-path", str(rep), "--redact", "--exit-code", "0"]), root)
    if not rep.exists():
        return None, "gitleaks produced no report"
    out += [dict(c, deterministic=True) for c in parse_sarif(rep, "gitleaks", root)]
    if (root / ".git").is_dir():  # history: deleted secrets are still exposed
        hrep = outdir / "gitleaks-history.sarif"
        run(tool_argv(b, ["git", str(root), "--report-format", "sarif", "--report-path", str(hrep), "--redact", "--no-banner", "--exit-code", "0"]), root)
        for c in parse_sarif(hrep, "gitleaks", root) if hrep.exists() else []:
            c.update(rule=c["rule"] + " (git history)", deterministic=True)
            out.append(c)
    return out, None


def s_semgrep(ctx):
    root, outdir, cfg, b = ctx["root"], ctx["outdir"], ctx["cfg"], ctx["bin"]
    rep = outdir / "semgrep.sarif"
    args = ["scan", "--sarif", "-o", str(rep), "--metrics=off", "--quiet", "--disable-version-check"]
    for c in cfg["semgrep_configs"]:
        args += ["--config", str(c)]
    for e in cfg["exclude"]:
        args += ["--exclude", e]
    code, _, err = run(tool_argv(b, args + [str(root)]), root, timeout=2400)
    if not rep.exists():
        return None, err[-300:]
    return parse_sarif(rep, "semgrep", root), None


def s_bandit(ctx):
    root, outdir, cfg, stack, b = ctx["root"], ctx["outdir"], ctx["cfg"], ctx["stack"], ctx["bin"]
    if ".py" not in stack["languages"]:
        return "skip", "no python files"
    rep = outdir / "bandit.json"
    globs = []
    for e in cfg["exclude"]:  # match excluded dirs at any depth (e.g. Backend/.venv), both separators
        globs += [f"*/{e}/*", "*" + chr(92) + e + chr(92) + "*", str(root / e)]
    run(tool_argv(b, ["-r", str(root), "-f", "json", "-o", str(rep), "-q", "-x", ",".join(globs)]), root)
    if not rep.exists():
        return None, "bandit produced no report"
    try:
        data = json.loads(rep.read_text(encoding="utf-8", errors="replace"))
    except ValueError as e:
        raise ToolOutputError(f"bandit: invalid JSON output ({e})")
    if data.get("errors"):
        ctx.setdefault("tool_errors", {})["bandit"] = len(data["errors"])
    out = []
    for r in data.get("results", []):
        fname = norm_path(r.get("filename", ""), root)
        if r.get("test_id") == "B101" and EXAMPLE_PATH.search(fname):
            continue  # assert in tests is how pytest works, not a vulnerability
        sev = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(r.get("issue_severity"), "medium")
        if r.get("issue_confidence") == "LOW" and sev != "low":
            sev = {"high": "medium", "medium": "low"}[sev]
        out.append(cand("bandit", r.get("test_id", ""), sev, fname,
                        r.get("line_number", 0), f"{r.get('issue_text', '')} [confidence {r.get('issue_confidence')}]"))
    return out, None


def s_osv(ctx):
    root, outdir, b = ctx["root"], ctx["outdir"], ctx["bin"]
    rep = outdir / "osv.sarif"
    code, so, se = run(tool_argv(b, ["scan", "source", "-r", "--format", "sarif", "--output", str(rep), str(root)]), root, timeout=1800)
    if not rep.exists() and code == 128 and "No package sources found" in so + se:
        return "skip", "no dependency manifests to check"  # not a failure: there is nothing to scan
    if not rep.exists():
        run(tool_argv(b, ["--format", "sarif", "--output", str(rep), "-r", str(root)]), root, timeout=1800)
    if not rep.exists():
        return None, "osv-scanner produced no report"
    return [dict(c, deterministic=True) for c in parse_sarif(rep, "osv-scanner", root)], None


def s_pip_audit(ctx):
    root, outdir, stack, b = ctx["root"], ctx["outdir"], ctx["stack"], ctx["bin"]
    reqs = [m for m in stack["manifests"] if m.endswith("requirements.txt")]
    if not reqs:
        return "skip", "no requirements.txt (osv-scanner covers other Python lockfiles)"
    out = []
    for req in reqs:
        code, so, err = run(tool_argv(b, ["-r", str(root / req), "-f", "json", "--progress-spinner", "off"]), root)
        try:
            data = json.loads(so)
        except json.JSONDecodeError:
            return None, (err or so)[-300:]
        (outdir / f"pip-audit-{hashlib.sha1(req.encode()).hexdigest()[:6]}.json").write_text(so, encoding="utf-8")
        deps = data.get("dependencies", []) if isinstance(data, dict) else data
        for d in deps or []:
            for v in d.get("vulns", []):
                fix = ",".join(v.get("fix_versions", [])) or "none"
                out.append(cand("pip-audit", v.get("id", ""), "high", req, 0,
                                f"{d.get('name')}=={d.get('version')} vulnerable ({v.get('id')}; severity not provided by pip-audit, "
                                f"defaulted to high); fixed in {fix}", deterministic=True))
    return out, None


def s_npm_audit(ctx):
    root, outdir, stack, b = ctx["root"], ctx["outdir"], ctx["stack"], ctx["bin"]
    locks = [m for m in stack["manifests"] if m.endswith(("package-lock.json", "npm-shrinkwrap.json"))]
    if not locks:
        return "skip", "no package-lock.json (osv-scanner covers yarn/pnpm lockfiles)"
    out = []
    for lock in locks:
        d = (root / lock).parent
        code, so, err = run(tool_argv(b, ["audit", "--json", "--omit=dev", "--ignore-scripts"]), d)
        try:
            data = json.loads(so)
        except json.JSONDecodeError:
            return None, (err or so)[-300:]
        (outdir / f"npm-audit-{hashlib.sha1(lock.encode()).hexdigest()[:6]}.json").write_text(so, encoding="utf-8")
        for name, v in (data.get("vulnerabilities") or {}).items():
            sev = {"critical": "critical", "high": "high", "moderate": "medium", "low": "low"}.get(v.get("severity"), "medium")
            via = [x.get("title") for x in v.get("via", []) if isinstance(x, dict)]
            out.append(cand("npm-audit", name, sev, lock, 0,
                            f"{name} {v.get('range', '')}: {'; '.join(via)[:150]} fixAvailable={bool(v.get('fixAvailable'))}",
                            deterministic=True))
    return out, None


def s_trivy(ctx):
    root, outdir, cfg, b = ctx["root"], ctx["outdir"], ctx["cfg"], ctx["bin"]
    rep = outdir / "trivy.sarif"
    args = ["fs", "--scanners", "vuln,misconfig", "--format", "sarif", "-o", str(rep), "--quiet"]
    for e in cfg["exclude"]:
        args += ["--skip-dirs", e]
    code, _, err = run(tool_argv(b, args + [str(root)]), root, timeout=2400)
    if not rep.exists():
        return None, err[-300:]
    return parse_sarif(rep, "trivy", root), None


def s_builtin_secrets(ctx):
    root, files = ctx["root"], ctx["files"]
    out, skipped_large = [], 0
    compiled = [(n, re.compile(p), s) for n, p, s in SECRET_PATTERNS]
    for p in files:
        name = p.name.lower()
        if p.suffix.lower() not in TEXT_EXT and not name.startswith(".env") and name not in ("dockerfile", "jenkinsfile", ".npmrc", ".pypirc", ".netrc"):
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = p.relative_to(root).as_posix()
        is_example = bool(EXAMPLE_PATH.search(rel))
        is_config = p.suffix.lower() in CONFIG_EXT or name.startswith(".env")
        ignored = rel in (ctx.get("ignored") or set())
        for i, line in enumerate(lines, 1):
            if len(line) > 4000:
                line = line[:4000]
            hits = []
            for name_, rx, sev in compiled:
                m = rx.search(line)
                if not m:
                    continue
                val = (m.groupdict().get("v") if m.groupdict() else None) or m.group(0)
                if PLACEHOLDER_VALUE.match(val.strip()):
                    continue
                if name_ in QUOTED_ONLY_RULES and not is_config:
                    vs = m.start("v")
                    if vs == 0 or line[vs - 1] not in "'\"`":
                        continue
                if name_ == "hardcoded-secret-assignment" and hits:
                    continue  # a specific rule already covers this line
                hits.append(name_)
                s = "low" if (is_example or ignored) else sev
                note = " (file is VCS-ignored: local secret, not committed)" if ignored else ""
                out.append(cand("builtin-secrets", name_, s, rel, i, f"possible {name_}: {val[:4]}****{note}",
                                deterministic=not (is_example or ignored)))
    for env in ctx["stack"]["env_files"]:
        if ctx.get("ignored") is None:
            out.append(cand("builtin-secrets", "env-file-present", "medium", env, 0,
                            f"{env} present; could not determine whether it is VCS-ignored — verify"))
        elif env in ctx["ignored"]:
            out.append(cand("builtin-secrets", "env-file-present", "info", env, 0,
                            f"{env} present locally and VCS-ignored; keep real secrets out of shared copies/backups"))
        else:
            out.append(cand("builtin-secrets", "env-file-present", "high" if ctx.get("is_git") else "medium", env, 0,
                            f"{env} present and NOT VCS-ignored; it may be committed or shipped", deterministic=True))
    ctx["skipped_large"] = skipped_large
    return out, None


SCANNERS = {  # name: (binary or None, fn)
    "builtin-secrets": (None, s_builtin_secrets),
    "gitleaks": ("gitleaks", s_gitleaks),
    "semgrep": ("semgrep", s_semgrep),
    "bandit": ("bandit", s_bandit),
    "osv-scanner": ("osv-scanner", s_osv),
    "pip-audit": ("pip-audit", s_pip_audit),
    "npm-audit": ("npm", s_npm_audit),
    "trivy": ("trivy", s_trivy),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def run_extra(name, desc, ctx):
    """Run one stack-triggered scanner from scanners_extra.EXTRA and normalize its output."""
    from scanners_extra import JSON_PARSERS
    _, _, trigger, kind, argv_fn, deterministic = desc
    root, outdir, b = ctx["root"], ctx["outdir"], ctx["bin"]
    if not trigger(ctx["stack"], ctx["files"], root):
        return "skip", "not applicable to this stack"
    if kind == "codeql":
        from scanners_extra import run_codeql
        return run_codeql(ctx, run, tool_argv, parse_sarif)
    args = argv_fn(root, outdir)
    if kind == "sarif-per-file":  # e.g. hadolint: one SARIF per Dockerfile
        out = []
        for p in ctx["files"]:
            if p.name.lower() == "dockerfile" or p.name.lower().endswith(".dockerfile"):
                rep = outdir / f"{name}-{len(out)}.sarif"
                code, so, err = run(tool_argv(b, args + [str(p)]), root)
                rep.write_text(so, encoding="utf-8")
                out += parse_sarif(rep, name, root)
        return out, None
    code, so, err = run(tool_argv(b, args), root, timeout=1800)
    if kind == "sarif-stdout":
        rep = outdir / f"{name}.sarif"
        rep.write_text(so, encoding="utf-8")
        res = parse_sarif(rep, name, root)
    elif kind == "sarif-file":
        reps = sorted(outdir.glob(f"{name}*.sarif")) or sorted(outdir.glob("results_sarif.sarif"))
        if not reps:
            return None, (err or so)[-300:]
        res = [c for r_ in reps for c in parse_sarif(r_, name, root)]
    else:
        try:
            res = JSON_PARSERS[kind](so, cand)
        except ValueError as e:
            raise ToolOutputError(f"{name}: invalid JSON output ({e})")
    return [dict(c, deterministic=c.get("deterministic") or deterministic) for c in res], None


def git_ignored(root: Path, files: list) -> set:
    """Relative paths git ignores (empty set when not a git repo or git is unavailable)."""
    if not (root / ".git").exists():
        return set()
    g = resolve_bin("git", root)
    if not g:
        return None
    # bytes + NUL separators: text mode on Windows would turn \n into \r\n and corrupt every path
    rels = b"\0".join(p.relative_to(root).as_posix().encode("utf-8") for p in files) + b"\0"
    try:
        r = subprocess.run([g, "-C", str(root), "check-ignore", "-z", "--stdin"], input=rels, capture_output=True, timeout=120)
        if r.returncode not in (0, 1):
            return None
        return {x.decode("utf-8", "replace") for x in r.stdout.split(b"\0") if x}
    except (OSError, subprocess.TimeoutExpired):
        return None


def kit_fingerprint() -> dict:
    """Hash of every prompt/agent/script/reference in the kit + each agent's model: which 'version of the reviewer' ran."""
    kit = Path(__file__).resolve().parent.parent
    h = hashlib.sha256()
    for p in sorted(kit.rglob("*")):
        if p.is_file() and p.suffix in (".md", ".py", ".json") and "__pycache__" not in p.parts:
            h.update(p.relative_to(kit).as_posix().encode())
            h.update(p.read_bytes())
    models = {}
    for a in sorted((kit / "agents").glob("*.md")):
        m = re.search(r"^model:\s*(\S+)", a.read_text(encoding="utf-8"), re.M)
        models[a.stem] = m.group(1) if m else "inherit"
    return {"kit_sha256": h.hexdigest()[:24], "agent_models": models}


def file_hash(p: Path) -> str:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    except OSError:
        return "absent"


def main():
    argv = [a for a in sys.argv[1:] if not a.startswith("--")]
    keep = "--keep-intermediate" in sys.argv
    root = Path(argv[0] if argv else ".").resolve()
    cfg, warnings = load_config(root)
    out_root = safe_dir(root / ".devsecops" / "out", root)
    outdir = safe_dir(out_root / "scan", root)
    parts = safe_dir(out_root / "parts", root)
    if not keep:  # fresh run: clear previous run's intermediate outputs (findings.json and history are kept)
        stale = [out_root / n for n in ("draft.json", "inventory.md", "candidates.json", "trace.jsonl")]
        stale += list(parts.glob("*.json")) + list(outdir.glob("*"))
        for p in stale:
            safe_unlink(p, root)

    files, skipped_links = list_files(root, cfg["exclude"])
    stack = detect_stack(root, files)
    ctx = {"root": root, "outdir": outdir, "cfg": cfg, "stack": stack, "files": files,
           "is_git": (root / ".git").exists(), "ignored": git_ignored(root, files)}

    tools_run, tools_missing, tools_skipped, tools_failed, versions, cands = [], [], {}, {}, {}, []
    from scanners_extra import EXTRA, OPT_IN
    for name, desc in EXTRA.items():  # stack-triggered: skipped silently when not applicable
        INSTALL_HINTS.setdefault(name, desc[1])
    plan = list(SCANNERS.items()) + [(n, (d[0], (lambda c, _n=n, _d=d: run_extra(_n, _d, c)))) for n, d in EXTRA.items()]
    for name, (binary, fn) in plan:
        if name in OPT_IN and cfg["scanners"].get(name) is not True:
            tools_skipped[name] = 'opt-in: enable with "scanners": {"' + name + '": true} in config.json'
            continue
        if name in EXTRA and not EXTRA[name][2](stack, files, root):
            tools_skipped[name] = "not applicable to this stack"
            continue
        if cfg["scanners"].get(name, True) is False:
            tools_skipped[name] = "disabled in config.json"
            continue
        if binary:
            b = resolve_bin(binary, root)
            if not b:
                tools_missing.append(name)
                continue
            ctx["bin"] = b
            versions[name] = tool_version(b)
        else:
            versions[name] = KIT_VERSION
        try:
            res, err = fn(ctx)
        except Exception as e:  # a broken scanner must not abort the others
            res, err = None, f"{type(e).__name__}: {e}"
        if res == "skip":
            tools_skipped[name] = err
        elif res is None:
            tools_failed[name] = err
        else:
            tools_run.append(name)
            cands.extend(res)

    # central exclusion: whatever a scanner ignored, results inside excluded dirs never reach the agents
    ex_names = {e for e in cfg["exclude"] if "/" not in e}
    ex_paths = [e for e in cfg["exclude"] if "/" in e]
    def excluded(rel: str) -> bool:
        parts = rel.split("/")
        return any(p in ex_names for p in parts[:-1]) or any(rel == x or rel.startswith(x + "/") for x in ex_paths)
    dropped_excluded = sum(1 for c in cands if excluded(c["file"]))
    cands = [c for c in cands if not excluded(c["file"])]
    if dropped_excluded:
        warnings.append(f"{dropped_excluded} scanner results inside excluded directories were discarded")
    seen = {}
    for c in cands:
        key = (c["file"], c["line"], c["rule"].lower(), c["tool"])
        if key not in seen or SEV_ORDER[c["severity"]] < SEV_ORDER[seen[key]["severity"]]:
            seen[key] = c
    cands = sorted(seen.values(), key=lambda c: (SEV_ORDER[c["severity"]], not c["deterministic"], c["file"], c["line"]))
    total = len(cands)
    truncated = total > cfg["max_candidates"]
    if truncated:  # never drop high/critical; truncate only lower severities
        must = [c for c in cands if SEV_ORDER[c["severity"]] <= 1]
        rest = [c for c in cands if SEV_ORDER[c["severity"]] > 1][: max(0, cfg["max_candidates"] - len(must))]
        cands = must + rest
        warnings.append(f"{total - len(cands)} low/medium candidates truncated (max_candidates={cfg['max_candidates']})")
    for i, c in enumerate(cands, 1):
        c["cid"] = f"C-{i:03d}"

    by_sev, by_tool = {}, {}
    for c in cands:
        by_sev[c["severity"]] = by_sev.get(c["severity"], 0) + 1
        by_tool[c["tool"]] = by_tool.get(c["tool"], 0) + 1

    git_head = "n/a"
    if (root / ".git").exists():
        g = resolve_bin("git", root)
        if g:
            code, so, _ = run([g, "-C", str(root), "rev-parse", "HEAD"], root, timeout=20)
            git_head = so.strip() if code == 0 else "unknown"
            code, so, _ = run([g, "-C", str(root), "status", "--porcelain"], root, timeout=60)
            if code == 0 and so.strip():
                git_head += "+dirty"

    summary = {
        "root": root.as_posix(), "stack": stack, "tools_run": tools_run,
        "tools_missing": {t: INSTALL_HINTS.get(t, "") for t in tools_missing},
        "tools_skipped": tools_skipped, "tools_failed": tools_failed,
        "candidates_total": total, "candidates_kept": len(cands), "truncated": truncated,
        "by_severity": by_sev, "by_tool": by_tool, "warnings": warnings,
        "skipped_links": skipped_links[:50], "skipped_large_files": ctx.get("skipped_large", 0),
        "manifest": {
            "kit_version": KIT_VERSION, "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "git_head": git_head, "python": platform.python_version(), "os": platform.platform(terse=True),
            "tool_versions": versions, "semgrep_configs": cfg["semgrep_configs"], **kit_fingerprint(),
            "input_hashes": {n: file_hash(root / ".devsecops" / n) for n in ("PROJECT_CONTEXT.md", "config.json", "decisions.json")},
        },
    }
    (out_root / "candidates.json").write_text(json.dumps(cands, indent=1), encoding="utf-8")
    (out_root / "scan-summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")

    print(f"stack: python={stack['python']} node={stack['node']} docker={stack['docker']} terraform={stack['terraform']} "
          f"k8s={stack['k8s']} ci={len(stack['ci'])} files={stack['file_count']}")
    print(f"tools run: {', '.join(tools_run) or 'none'}")
    if tools_missing:
        print(f"tools missing (coverage gap): {', '.join(tools_missing)}")
    if tools_failed:
        print(f"tools failed: {tools_failed}")
    for w in warnings:
        print(f"warning: {w}")
    print(f"candidates: {len(cands)} kept of {total} | by severity: {by_sev}")
    print("wrote .devsecops/out/candidates.json and scan-summary.json")


if __name__ == "__main__":
    main()
