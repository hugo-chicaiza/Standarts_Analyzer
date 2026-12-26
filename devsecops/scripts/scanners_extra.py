"""Additional, stack-triggered scanners for scan.py (Phase 2: language and platform coverage).

Each descriptor runs only when its trigger matches the detected stack and the binary is on PATH (never from inside
the scanned project). Output is normalized through scan.parse_sarif or a small JSON parser. Dependency scanners are
marked deterministic (their high/critical results are always promoted to the register).
"""
import json
from pathlib import Path


def _langs(stack, *exts):
    return any(e in stack["languages"] for e in exts)


def _manifest(stack, *names):
    return any(m.rsplit("/", 1)[-1].lower() in names for m in stack["manifests"])


def _has(files, root, pred):
    return any(pred(p.relative_to(root).as_posix()) for p in files)


# name: (binary, install hint, trigger(stack, files, root) -> bool, kind, args(root, out) -> list, deterministic)
EXTRA = {
    "zizmor": ("zizmor", "pip install zizmor  (GitHub Actions security linter)",
               lambda s, f, r: bool([c for c in s["ci"] if ".github/workflows/" in c]),
               "sarif-stdout", lambda root, out: ["--format", "sarif", "--no-progress", str(root / ".github" / "workflows")], False),
    "hadolint": ("hadolint", "https://github.com/hadolint/hadolint (winget install hadolint / brew install hadolint)",
                 lambda s, f, r: s["docker"], "sarif-per-file",
                 lambda root, out: ["-f", "sarif", "--no-fail"], False),
    "checkov": ("checkov", "pip install checkov  (IaC: Terraform, Kubernetes, Dockerfile, ARM/Bicep, CloudFormation)",
                lambda s, f, r: s["terraform"] or s["k8s"] or _has(f, r, lambda x: x.endswith((".bicep", ".template.json"))),
                "sarif-file", lambda root, out: ["-d", str(root), "-o", "sarif", "--output-file-path", str(out), "--quiet",
                                                 "--skip-path", "node_modules", "--skip-path", ".venv", "--soft-fail"], False),
    "gosec": ("gosec", "go install github.com/securego/gosec/v2/cmd/gosec@latest",
              lambda s, f, r: _langs(s, ".go"), "sarif-file",
              lambda root, out: ["-fmt", "sarif", "-out", str(out / "gosec.sarif"), "-no-fail", "-quiet", "./..."], False),
    "govulncheck": ("govulncheck", "go install golang.org/x/vuln/cmd/govulncheck@latest",
                    lambda s, f, r: _manifest(s, "go.mod"), "sarif-stdout",
                    lambda root, out: ["-format", "sarif", "./..."], True),
    "cargo-audit": ("cargo-audit", "cargo install cargo-audit",
                    lambda s, f, r: _manifest(s, "cargo.lock"), "json-cargo-audit",
                    lambda root, out: ["audit", "--json"], True),
    "brakeman": ("brakeman", "gem install brakeman  (Ruby on Rails SAST)",
                 lambda s, f, r: _manifest(s, "gemfile.lock") and _has(f, r, lambda x: x.startswith("app/controllers/")),
                 "sarif-file", lambda root, out: ["-q", "--no-pager", "-f", "sarif", "-o", str(out / "brakeman.sarif"), str(root)], False),
    "composer-audit": ("composer", "https://getcomposer.org (PHP dependency audit)",
                       lambda s, f, r: _manifest(s, "composer.lock"), "json-composer",
                       lambda root, out: ["audit", "--format=json", "--no-interaction", "--locked"], True),
    "dotnet-vulnerable": ("dotnet", ".NET SDK (dotnet list package --vulnerable)",
                          lambda s, f, r: _langs(s, ".cs") and _has(f, r, lambda x: x.endswith((".csproj", ".sln"))),
                          "json-dotnet", lambda root, out: ["list", "package", "--vulnerable", "--include-transitive", "--format", "json"], True),
    "cppcheck": ("cppcheck", "https://cppcheck.sourceforge.io (C/C++ static analysis; MISRA addon available)",
                 lambda s, f, r: _langs(s, ".c", ".cpp", ".cc", ".h", ".hpp"), "sarif-file",
                 lambda root, out: ["--enable=warning,portability", "--inconclusive", "--quiet", "--output-format=sarif",
                                    f"--output-file={out / 'cppcheck.sarif'}", "-i", "node_modules", "-i", "build", str(root)], False),
}

EXTRA["codeql"] = ("codeql", "https://github.com/github/codeql-action/releases (CodeQL bundle). License: free for OSI open "
                   "source and academic research; other private code needs GitHub Advanced Security",
                   lambda s, f, r: bool(codeql_languages(s)), "codeql", lambda root, out: [], False)

# Opt-in scanners never run unless config.json sets "scanners": {"<name>": true}
OPT_IN = {"codeql"}

CODEQL_LANG = {".py": "python", ".js": "javascript", ".ts": "javascript", ".tsx": "javascript", ".jsx": "javascript",
               ".java": "java", ".kt": "java", ".cs": "csharp", ".go": "go", ".rb": "ruby", ".c": "cpp", ".cpp": "cpp",
               ".cc": "cpp", ".h": "cpp", ".swift": "swift"}
CODEQL_BUILDLESS = {"java", "csharp", "cpp"}  # analyzed with --build-mode=none (no compile step needed)


def codeql_languages(stack, wanted=None):
    found = []
    for ext in stack["languages"]:
        lang = CODEQL_LANG.get(ext)
        if lang and lang not in found:
            found.append(lang)
    return [l for l in found if not wanted or l in wanted]


def run_codeql(ctx, run, tool_argv, parse_sarif):
    """Create a CodeQL database per language from the local files and run the security suite. Nothing is uploaded."""
    cfg = ctx["cfg"].get("codeql") if isinstance(ctx["cfg"].get("codeql"), dict) else {}
    if not str(cfg.get("license_ack", "")).strip():
        return "skip", ("set codeql.license_ack in config.json (e.g. 'open-source', 'academic' or 'ghas') to confirm "
                        "you may run CodeQL on this code")
    suite = cfg.get("suite") or "security-extended"
    langs = codeql_languages(ctx["stack"], cfg.get("languages") or None)
    root, outdir, b = ctx["root"], ctx["outdir"], ctx["bin"]
    out, errors = [], []
    for lang in langs:
        db = outdir / f"codeql-db-{lang}"
        args = ["database", "create", str(db), f"--language={lang}", f"--source-root={root}", "--overwrite"]
        if lang in CODEQL_BUILDLESS:
            args.append("--build-mode=none")
        code, so, err = run(tool_argv(b, args), root, timeout=3600)
        if code != 0:
            errors.append(f"{lang}: database create failed: {(err or so)[-160:]}")
            continue
        rep = outdir / f"codeql-{lang}.sarif"
        code, so, err = run(tool_argv(b, ["database", "analyze", str(db), f"codeql/{lang}-queries:codeql-suites/{lang}-{suite}.qls",
                                          "--format=sarif-latest", f"--output={rep}", "--download"]), root, timeout=3600)
        if code != 0 or not rep.exists():
            errors.append(f"{lang}: analyze failed: {(err or so)[-160:]}")
            continue
        out += parse_sarif(rep, "codeql", root)
    if errors and not out:
        return None, "; ".join(errors)[-300:]
    return out, None


SEV_MAP = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}


def parse_json_cargo_audit(text, cand):
    d = json.loads(text)
    out = []
    for v in (d.get("vulnerabilities") or {}).get("list", []):
        a, p = v.get("advisory", {}), v.get("package", {})
        out.append(cand("cargo-audit", a.get("id", ""), "high", "Cargo.lock", 0,
                        f"{p.get('name')} {p.get('version')}: {a.get('title', '')} ({a.get('id')}); "
                        f"patched: {','.join(v.get('versions', {}).get('patched', [])) or 'none'}", deterministic=True))
    return out


def parse_json_composer(text, cand):
    d = json.loads(text or "{}")
    out = []
    for pkg, advs in (d.get("advisories") or {}).items():
        for a in advs if isinstance(advs, list) else advs.values():
            out.append(cand("composer-audit", a.get("advisoryId") or a.get("cve") or pkg,
                            SEV_MAP.get(str(a.get("severity", "high")).lower(), "high"), "composer.lock", 0,
                            f"{pkg} {a.get('affectedVersions', '')}: {a.get('title', '')} {a.get('cve') or ''}", deterministic=True))
    return out


def parse_json_dotnet(text, cand):
    d = json.loads(text)
    out = []
    for proj in d.get("projects", []):
        for fw in proj.get("frameworks", []):
            for pk in fw.get("topLevelPackages", []) + fw.get("transitivePackages", []):
                for v in pk.get("vulnerabilities", []):
                    out.append(cand("dotnet-vulnerable", v.get("advisoryurl", pk.get("id")),
                                    SEV_MAP.get(str(v.get("severity", "high")).lower(), "high"),
                                    Path(proj.get("path", "")).name or "project", 0,
                                    f"{pk.get('id')} {pk.get('resolvedVersion')}: {v.get('advisoryurl')}", deterministic=True))
    return out


JSON_PARSERS = {"json-cargo-audit": parse_json_cargo_audit, "json-composer": parse_json_composer,
                "json-dotnet": parse_json_dotnet}
