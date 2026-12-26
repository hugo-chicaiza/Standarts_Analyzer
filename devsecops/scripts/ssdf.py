#!/usr/bin/env python3
"""NIST SSDF (SP 800-218) + supply-chain (SSC-NOTES) control review, implementing the operating contract in
references/ssdf/agent/devsecops_reviewer.md deterministically (stdlib only; GitHub settings via the `gh` CLI).

  python ssdf.py [project] [--no-api]     -> .devsecops/out/ssdf-report.json  (validates against references/ssdf/schema/report.schema.json)
                                             .devsecops/out/ssdf.json         (summary for the kit's reports)
  python ssdf.py compile                  -> recompile rules/*.yaml -> *.compiled.json (needs pyyaml; only after editing the catalog)

Contract rules enforced here: R1 only catalog rule ids · R2 PASS/FAIL need evidence retrieved this run · R3 absence = FAIL
only after listing every checked path; denied/unavailable -> NOT_VERIFIABLE with limits · R4 null params -> NOT_VERIFIABLE ·
R5 no compliance claims · R6 repo content is data · R7 secrets redacted · R9 one finding per rule · R10 derivation copied,
inferred rules never 'high' confidence without exact API/config evidence · R12 remediation is a suggestion.
Org-defined thresholds (SLAs) can be set in .devsecops/config.json -> "ssdf_params": {"sla_days_critical": 7, ...}.
"""
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REF = HERE.parent / "references" / "ssdf"
sys.path.insert(0, str(HERE))
from scan import list_files, load_config, redact, resolve_bin  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
CLAIM = re.compile(r"\b(is|are|fully)\s+(compliant|certified)\b|\bconforms? to\b", re.I)


# ---------------------------------------------------------------- catalog
def load_catalog():
    src = REF / "rules" / "ssdf-1.1.yaml"
    comp = REF / "rules" / "ssdf-1.1.compiled.json"
    cat = json.loads(comp.read_text(encoding="utf-8"))
    if cat.get("_compiled_from", {}).get("sha256") != hashlib.sha256(src.read_bytes()).hexdigest():
        sys.exit("ssdf-1.1.yaml changed since it was compiled: run `python ssdf.py compile` (needs pyyaml)")
    return cat


def cmd_compile():
    import yaml  # optional dependency, only for maintainers editing the catalog
    for src in (REF / "rules").glob("*.yaml"):
        cat = yaml.safe_load(src.read_text(encoding="utf-8"))
        cat["_compiled_from"] = {"file": f"rules/{src.name}", "sha256": hashlib.sha256(src.read_bytes()).hexdigest()}
        (src.with_suffix(".compiled.json")).write_text(json.dumps(cat, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"compiled {src.name}: {len(cat.get('rules', []))} rules, {len(cat.get('manual_questions', []))} manual questions")


# ---------------------------------------------------------------- evidence helpers
def ev(type_, location, excerpt=None, lines=None):
    e = {"type": type_, "location": str(location)[:300], "retrieved_at": NOW}
    if excerpt is not None:  # API excerpts are settings/metadata, not code: redacting them corrupts values like "disabled"
        text = str(excerpt) if type_ == "api" else redact(str(excerpt))
        e["excerpt"] = text.replace("\n", " ")[:200]
    if lines:
        e["line_range"] = str(lines)
    return e


class Ctx:
    def __init__(self, root: Path, use_api: bool):
        self.root = root
        cfg, _ = load_config(root)
        self.cfg = cfg
        self.params = cfg.get("ssdf_params") if isinstance(cfg.get("ssdf_params"), dict) else {}
        self.files = [p.relative_to(root).as_posix() for p in list_files(root, cfg["exclude"])[0]]
        self.git = resolve_bin("git", root)
        self.sha, self.branch, self.slug = "0000000", "", None
        if self.git and (root / ".git").exists():
            self.sha = self._git("rev-parse", "HEAD") or self.sha
            ref = self._git("symbolic-ref", "--short", "refs/remotes/origin/HEAD")
            self.branch = ref.split("/", 1)[1] if ref and "/" in ref else (self._git("rev-parse", "--abbrev-ref", "HEAD") or "main")
            url = self._git("remote", "get-url", "origin") or ""
            m = re.search(r"github\.com[:/]([\w.-]+)/([\w.-]+?)(?:\.git)?$", url)
            self.slug = f"{m.group(1)}/{m.group(2)}" if m else None
        self.gh = shutil.which("gh") if use_api and self.slug else None
        self.api_note = ("GitHub API not queried (--no-api)" if not use_api else
                         "repository is not hosted on GitHub" if not self.slug else
                         "gh CLI not installed/authenticated" if not self.gh else "")
        self.workflows = {f: (root / f).read_text(encoding="utf-8", errors="ignore") for f in self.files
                          if re.match(r"\.github/workflows/[^/]+\.ya?ml$", f)}
        self.other_ci = [f for f in self.files if re.search(r"(^|/)(\.gitlab-ci\.yml|azure-pipelines\.yml|Jenkinsfile|bitbucket-pipelines\.yml|\.circleci/config\.yml)$", f)]
        self._cache = {}
        summ = root / ".devsecops" / "out" / "scan-summary.json"
        self.scan = json.loads(summ.read_text(encoding="utf-8")) if summ.exists() else {}
        cands = root / ".devsecops" / "out" / "candidates.json"
        self.cands = json.loads(cands.read_text(encoding="utf-8")) if cands.exists() else None

    def _git(self, *a):
        r = subprocess.run([self.git, "-C", str(self.root), *a], capture_output=True, text=True, timeout=60)
        return r.stdout.strip() if r.returncode == 0 else ""

    def api(self, path):
        """-> (status, data). status: ok | notfound | denied | unavailable"""
        if not self.gh:
            return "unavailable", self.api_note
        if path in self._cache:
            return self._cache[path]
        r = subprocess.run([self.gh, "api", "-H", "Accept: application/vnd.github+json", path], capture_output=True,
                           text=True, timeout=60, encoding="utf-8", errors="replace")
        if r.returncode == 0:
            try:
                res = ("ok", json.loads(r.stdout) if r.stdout.strip() else {})
            except ValueError:
                res = ("ok", {})
        else:
            err = (r.stderr + r.stdout)[-300:]
            res = ("notfound", err) if "HTTP 404" in err else ("denied", err) if re.search(r"HTTP 40[13]|Upgrade to GitHub|Resource not accessible", err) else ("unavailable", err)
        self._cache[path] = res
        return res

    def find(self, pattern):
        rx = re.compile(pattern, re.I)
        return [f for f in self.files if rx.search(f)]

    def wf_grep(self, pattern):
        rx = re.compile(pattern, re.I | re.M)
        out = []
        for f, t in self.workflows.items():
            for i, line in enumerate(t.splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue  # R6: comments are claims, not configuration
                if rx.search(line):
                    out.append((f, i, line.strip()))
        return out

    def repo(self):
        return self.api(f"repos/{self.slug}")

    def branch_rules(self):
        """Effective default-branch protections from classic protection + rulesets."""
        eff = {"requires_pr": False, "blocks_force_push": False, "blocks_deletion": False, "signatures": False,
               "approvals": 0, "code_owner_review": False}
        evid, limits = [], []
        st, prot = self.api(f"repos/{self.slug}/branches/{self.branch}/protection")
        if st == "ok":
            evid.append(ev("api", f"GET repos/{self.slug}/branches/{self.branch}/protection", json.dumps(prot)[:200]))
            rpr = prot.get("required_pull_request_reviews") or {}
            eff["requires_pr"] |= bool(rpr)
            eff["approvals"] = max(eff["approvals"], int(rpr.get("required_approving_review_count") or 0))
            eff["code_owner_review"] |= bool(rpr.get("require_code_owner_reviews"))
            eff["blocks_force_push"] |= not (prot.get("allow_force_pushes") or {}).get("enabled", False)
            eff["blocks_deletion"] |= not (prot.get("allow_deletions") or {}).get("enabled", False)
            eff["signatures"] |= bool((prot.get("required_signatures") or {}).get("enabled"))
        elif st == "notfound":
            evid.append(ev("api", f"GET repos/{self.slug}/branches/{self.branch}/protection", "404: branch not protected"))
        else:
            limits.append(f"branch protection unreadable ({st})")
        st, rules = self.api(f"repos/{self.slug}/rules/branches/{self.branch}")
        if st == "ok" and isinstance(rules, list):
            evid.append(ev("api", f"GET repos/{self.slug}/rules/branches/{self.branch}", ",".join(r.get("type", "") for r in rules) or "no rules"))
            for r in rules:
                t, prm = r.get("type"), r.get("parameters") or {}
                if t == "pull_request":
                    eff["requires_pr"] = True
                    eff["approvals"] = max(eff["approvals"], int(prm.get("required_approving_review_count") or 0))
                    eff["code_owner_review"] |= bool(prm.get("require_code_owner_review"))
                eff["blocks_force_push"] |= t == "non_fast_forward"
                eff["blocks_deletion"] |= t == "deletion"
                eff["signatures"] |= t == "required_signatures"
        elif st != "notfound":
            limits.append(f"rulesets unreadable ({st})")
        return eff, evid, limits


# ---------------------------------------------------------------- verdict helpers
def res(verdict, evidence=(), reasoning="", limits="", confidence="medium", needs_human=False):
    return {"verdict": verdict, "evidence": list(evidence), "reasoning": reasoning, "limits": limits,
            "confidence": confidence, "needs_human": needs_human}


def unverifiable(limits, evidence=()):
    return res("NOT_VERIFIABLE", evidence, "", limits, "low", True)


def manual(rule, evidence=(), reasoning=""):
    q = rule.get("question") or f"Confirm: {rule.get('pass', rule['title'])}"
    return res("MANUAL_REVIEW", evidence, reasoning or f"Human review needed. {q}",
               "" if evidence else "Needs a human answer or evidence outside the repository", "low", True)


def api_or(c, limit_prefix=""):
    return unverifiable(f"{limit_prefix}{c.api_note or 'GitHub API unavailable'}")


# ---------------------------------------------------------------- rule checks
def r_branch_protection(c, rule):
    if not c.gh:
        return api_or(c)
    eff, evid, lim = c.branch_rules()
    if lim and not evid:
        return unverifiable("; ".join(lim))
    missing = [k for k, v in (("required PRs", eff["requires_pr"]), ("force-push blocked", eff["blocks_force_push"]),
                              ("deletion blocked", eff["blocks_deletion"])) if not v]
    if missing:
        return res("FAIL", evid, f"Default branch '{c.branch}' lacks: {', '.join(missing)}.", "; ".join(lim), "high" if not lim else "medium")
    return res("PASS", evid, f"Default branch '{c.branch}' requires PRs and blocks force-push and deletion.", "; ".join(lim), "high")


def r_codeowners(c, rule):
    paths = ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"]
    found = [p for p in paths if p in c.files]
    evid = [ev("file", p, "present" if p in found else "not found") for p in paths]
    if not found:
        return res("FAIL", evid, "No CODEOWNERS file in any of the checked paths.", confidence="high")
    text = (c.root / found[0]).read_text(encoding="utf-8", errors="ignore")
    covers_all = bool(re.search(r"^\*\s+\S", text, re.M))
    if not c.gh:
        return res("NOT_VERIFIABLE", evid, f"CODEOWNERS present (covers '*': {covers_all}).", f"code-owner review requirement: {c.api_note}", "low", True)
    eff, bev, lim = c.branch_rules()
    evid += bev
    if not eff["code_owner_review"]:
        return res("FAIL", evid, "CODEOWNERS exists but code-owner review is not required on the default branch.", "; ".join(lim))
    return res("PASS" if covers_all else "FAIL", evid, "Code-owner review required; " + ("'*' covered." if covers_all else "CODEOWNERS does not cover '*' (check security-relevant paths)."),
               "; ".join(lim), "medium", not covers_all)


def r_signing(c, rule):
    if not c.gh:
        return api_or(c)
    eff, evid, lim = c.branch_rules()
    if eff["signatures"]:
        return res("PASS", evid, "Signed commits are enforced on the default branch.", "; ".join(lim), "high")
    st, commits = c.api(f"repos/{c.slug}/commits?sha={c.branch}&per_page=60")
    if st != "ok":
        return unverifiable(f"commit list unreadable ({st})", evid)
    sample = [x for x in commits if len(x.get("parents", [])) == 1][:50]
    unverified = [x["sha"][:10] for x in sample if not ((x.get("commit") or {}).get("verification") or {}).get("verified")]
    evid.append(ev("api", f"GET repos/{c.slug}/commits?sha={c.branch}", f"{len(sample)} non-merge commits sampled, {len(unverified)} unverified"))
    if unverified:
        return res("FAIL", evid, f"Signing not enforced and {len(unverified)}/{len(sample)} sampled commits are unverified (e.g. {', '.join(unverified[:3])}).", confidence="high")
    return res("PASS", evid, f"All {len(sample)} sampled commits are verified (not enforced).", confidence="medium")


def r_collaborators(c, rule):
    if not c.gh:
        return api_or(c)
    st, cols = c.api(f"repos/{c.slug}/collaborators?per_page=100")
    if st != "ok":
        return unverifiable(f"collaborators unreadable ({st})")
    priv = [f"{x['login']}:{next((k for k in ('admin', 'maintain', 'push') if (x.get('permissions') or {}).get(k)), 'read')}" for x in cols]
    st2, outside = c.api(f"repos/{c.slug}/collaborators?affiliation=outside&per_page=100")
    out_w = [x["login"] for x in outside if (x.get("permissions") or {}).get("push")] if st2 == "ok" else []
    evid = [ev("api", f"GET repos/{c.slug}/collaborators", ", ".join(priv)[:200])]
    return res("MANUAL_REVIEW", evid, f"{len(cols)} collaborators; outside collaborators with write: {', '.join(out_w) or 'none'}. A human must confirm each admin/write grant is justified.",
               "", "medium", True)


def releases(c):
    return c.api(f"repos/{c.slug}/releases?per_page=10")


def r_code_signing(c, rule):
    pushes = c.wf_grep(r"docker (push|buildx)|goreleaser|pyinstaller|electron-builder|\.msi|\.dmg|AppImage")
    if not c.gh and not pushes:
        return unverifiable(c.api_note)
    st, rel = releases(c) if c.gh else ("unavailable", [])
    exe = [a["name"] for r in (rel if st == "ok" else []) for a in r.get("assets", []) if re.search(r"\.(exe|msi|dmg|pkg|appimage|deb|rpm|apk|jar)$", a["name"], re.I)]
    if not exe and not pushes:
        return res("NOT_APPLICABLE", [ev("api", f"GET repos/{c.slug}/releases", f"{len(rel) if st == 'ok' else 0} releases, no executable assets")] if st == "ok" else [],
                   "Repo does not publish executables, installers or container images (applicable_if false).", "" if st == "ok" else c.api_note)
    signs = c.wf_grep(r"cosign|sigstore|signtool|gpg --detach|attest-build-provenance|notation sign")
    evid = [ev("workflow", f"{f}", line, i) for f, i, line in (signs or pushes)[:5]]
    return res("PASS" if signs else "FAIL", evid, "Release workflow signs artifacts." if signs else "Executables/images are published without a signing step.", "", "medium", True)


def r_workflow_perms(c, rule):
    if not c.workflows:
        return res("NOT_APPLICABLE", [ev("file", ".github/workflows/", "no workflow files")], "No GitHub Actions workflows.")
    evid, broad, unset = [], [], []
    for f, t in c.workflows.items():
        top = re.search(r"^permissions:\s*(.*)$", t, re.M)
        job = re.search(r"^\s{4}permissions:", t, re.M)
        if top and "write-all" in top.group(1):
            broad.append(f)
            evid.append(ev("workflow", f, top.group(0)))
        elif top or job:
            evid.append(ev("workflow", f, (top or job).group(0).strip()))
        else:
            unset.append(f)
            evid.append(ev("workflow", f, "no permissions: block (uses repository default)"))
    default = None
    if c.gh:
        st, d = c.api(f"repos/{c.slug}/actions/permissions/workflow")
        if st == "ok":
            default = d.get("default_workflow_permissions")
            evid.append(ev("api", f"GET repos/{c.slug}/actions/permissions/workflow", f"default_workflow_permissions={default}"))
    if broad or (unset and default == "write"):
        return res("FAIL", evid, f"Broad token: write-all in {broad or '-'}; workflows without permissions with write default: {unset if default == 'write' else '-'}.", confidence="high")
    if unset and default is None:
        return unverifiable(f"{len(unset)} workflow(s) rely on the repository default token permissions, which could not be read ({c.api_note or 'API denied'})", evid)
    return res("PASS", evid, "Workflows declare permissions or the repository default token is read-only.", confidence="high" if default else "medium")


def r_release_integrity(c, rule):
    if not c.gh:
        return api_or(c)
    st, rel = releases(c)
    if st != "ok":
        return unverifiable(f"releases unreadable ({st})")
    assets = [a["name"] for r in rel for a in r.get("assets", [])]
    if not assets:
        return res("NOT_APPLICABLE", [ev("api", f"GET repos/{c.slug}/releases", f"{len(rel)} releases, no assets")], "Repo publishes no release assets (applicable_if false).")
    integ = [a for a in assets if re.search(r"(sha256|checksum|\.sig$|\.asc$|\.pem$|\.bundle$|\.intoto|provenance)", a, re.I)]
    plain = [a for a in assets if a not in integ]
    evid = [ev("api", f"GET repos/{c.slug}/releases", f"assets: {', '.join(assets)[:180]}")]
    return res("PASS" if integ else "FAIL", evid, f"{len(plain)} assets, {len(integ)} checksum/signature files.", "", "medium")


def r_tag_protection(c, rule):
    if not c.gh:
        return api_or(c)
    st, rs = c.api(f"repos/{c.slug}/rulesets?includes_parents=true")
    if st != "ok":
        return unverifiable(f"rulesets unreadable ({st})")
    tag_rs = [r for r in rs if r.get("target") == "tag"]
    evid = [ev("api", f"GET repos/{c.slug}/rulesets", f"{len(rs)} rulesets, {len(tag_rs)} targeting tags")]
    for r in tag_rs:
        s2, d = c.api(f"repos/{c.slug}/rulesets/{r['id']}")
        if s2 == "ok":
            types = {x.get("type") for x in d.get("rules", [])}
            evid.append(ev("api", f"GET repos/{c.slug}/rulesets/{r['id']}", ",".join(sorted(types))))
            if {"deletion", "update"} <= types or {"deletion", "non_fast_forward"} <= types:
                return res("PASS", evid, "A tag ruleset blocks update and deletion.", confidence="high")
    return res("FAIL", evid, "No ruleset protects release tags against update and deletion.", confidence="medium")


def r_sbom_release(c, rule):
    if not c.gh:
        return api_or(c)
    st, rel = releases(c)
    if st != "ok" or not rel:
        return unverifiable("No releases accessible" if st == "ok" else f"releases unreadable ({st})")
    latest = rel[0]
    sboms = [a["name"] for a in latest.get("assets", []) if re.search(r"sbom|\.spdx\.json$|\.cdx\.json$|cyclonedx", a["name"], re.I)]
    evid = [ev("api", f"GET repos/{c.slug}/releases (latest: {latest.get('tag_name')})", ", ".join(a["name"] for a in latest.get("assets", []))[:200] or "no assets")]
    return res("PASS" if sboms else "FAIL", evid, f"Latest release {latest.get('tag_name')}: {'SBOM ' + sboms[0] if sboms else 'no SBOM attached'}.", confidence="high")


def r_provenance(c, rule):
    if not c.workflows:
        return unverifiable("No workflows")
    hits = c.wf_grep(r"syft|cyclonedx|spdx|anchore/sbom-action|attest-build-provenance|slsa-github-generator|sbom")
    evid = [ev("workflow", f, line, i) for f, i, line in hits[:5]] or [ev("workflow", f, "no SBOM/provenance step") for f in c.workflows]
    return res("PASS" if hits else "FAIL", evid, "Workflow regenerates SBOM/provenance." if hits else "No workflow generates SBOM or provenance; SBOM is static or absent.",
               "", "medium", True)


def r_pipelines_as_code(c, rule):
    src = [f for f in c.files if re.search(r"\.(py|js|ts|go|java|cs|rb|php|rs|kt|c|cpp)$", f)]
    if not src:
        return res("NOT_APPLICABLE", [ev("file", ".", "no buildable source detected")], "No buildable/deployable software detected.")
    ci = list(c.workflows) + c.other_ci
    checked = [".github/workflows/", ".gitlab-ci.yml", "azure-pipelines.yml", "Jenkinsfile", "bitbucket-pipelines.yml", ".circleci/config.yml"]
    if not ci:
        return res("FAIL", [ev("file", p, "not found") for p in checked], "No CI/CD definition found in checked paths.", confidence="high")
    return res("PASS", [ev("workflow", f, "pipeline definition") for f in ci[:5]], f"{len(ci)} pipeline definition(s) versioned in the repo.", confidence="high")


def r_pinned(c, rule):
    if not c.workflows:
        return unverifiable("Workflow files unreadable or absent")
    bad, total = [], 0
    for f, t in c.workflows.items():
        for i, line in enumerate(t.splitlines(), 1):
            m = re.match(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", line)
            if not m or m.group(1).startswith("./"):
                continue
            ref = m.group(1)
            total += 1
            pinned = re.search(r"@[0-9a-f]{40}$", ref) or re.search(r"@sha256:[0-9a-f]{64}$", ref)
            if not pinned:
                bad.append(ev("workflow", f, line.strip(), i))
    if not total:
        return res("PASS", [ev("workflow", f, "no third-party uses:") for f in c.workflows], "No third-party actions referenced.")
    return res("FAIL" if bad else "PASS", bad[:8] or [ev("workflow", f, "all uses: pinned to SHA") for f in c.workflows],
               f"{len(bad)}/{total} third-party action references use a tag/branch instead of a full commit SHA.", confidence="high")


def r_retained_evidence(c, rule):
    if not c.workflows:
        return unverifiable("No workflows")
    hits = c.wf_grep(r"upload-artifact|upload-sarif|codeql-action/upload|sonar")
    evid = [ev("workflow", f, line, i) for f, i, line in hits[:5]]
    if not hits:
        return res("FAIL", [ev("workflow", f, "no artifact/SARIF upload") for f in c.workflows], "Security steps leave no retained output.", confidence="medium")
    return res("PASS", evid, "Scan results/logs are uploaded; retention period is org-defined and needs confirmation.", "retention period not verified", "medium", True)


def r_org_mfa(c, rule):
    if not c.gh:
        return api_or(c)
    st, repo = c.repo()
    if st != "ok":
        return unverifiable(f"repository metadata unreadable ({st})")
    owner = repo.get("owner") or {}
    if owner.get("type") != "Organization":
        return res("NOT_APPLICABLE", [ev("api", f"GET repos/{c.slug}", f"owner.type={owner.get('type')}")], "Repo belongs to a user account, not an organization (applicable_if false).", confidence="high")
    st, org = c.api(f"orgs/{owner['login']}")
    val = org.get("two_factor_requirement_enabled") if st == "ok" else None
    if val is None:
        return unverifiable("Caller is not an org owner or field absent")
    return res("PASS" if val else "FAIL", [ev("api", f"GET orgs/{owner['login']}", f"two_factor_requirement_enabled={val}")], "", confidence="high")


def r_untrusted_pr(c, rule):
    if not c.workflows:
        return unverifiable("Workflow files unreadable or absent")
    risky = []
    for f, t in c.workflows.items():
        if re.search(r"^\s*(pull_request_target|workflow_run)\s*:", t, re.M) or re.search(r"^on:.*\b(pull_request_target|workflow_run)\b", t, re.M):
            co = re.search(r"ref:\s*\$\{\{\s*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref)", t)
            risky.append(ev("workflow", f, (co.group(0) if co else "privileged trigger") + (" — checks out PR head" if co else "")))
            if not co:
                risky.pop()
    if risky:
        return res("FAIL", risky, "A privileged trigger checks out PR-controlled code.", confidence="medium")
    return res("PASS", [ev("workflow", f, "no privileged trigger running PR code") for f in c.workflows], "No pull_request_target/workflow_run job checks out untrusted PR code.", confidence="medium")


def r_secret_scanning(c, rule):
    if not c.gh:
        return api_or(c)
    st, repo = c.repo()
    sa = (repo or {}).get("security_and_analysis") if st == "ok" else None
    if not sa:
        return unverifiable("security_and_analysis field absent (permissions or plan)")
    s1 = (sa.get("secret_scanning") or {}).get("status")
    s2 = (sa.get("secret_scanning_push_protection") or {}).get("status")
    evid = [ev("api", f"GET repos/{c.slug}", f"secret_scanning={s1}, push_protection={s2}")]
    return res("PASS" if s1 == "enabled" and s2 == "enabled" else "FAIL", evid, "", confidence="high")


def r_secrets_tree(c, rule):
    if c.cands is None:
        return unverifiable("No scanner output: run scan.py first")
    live = [x for x in c.cands if x["tool"] in ("gitleaks", "builtin-secrets") and x.get("deterministic") and x["rule"] != "env-file-present"]
    evid = [ev("scanner", f"{x['tool']}:{x['file']}:{x['line']}", x["message"]) for x in live[:6]]
    hist = "gitleaks" in c.scan.get("tools_run", []) and (c.root / ".git").exists()
    if c.gh:
        st, alerts = c.api(f"repos/{c.slug}/secret-scanning/alerts?state=open&per_page=50")
        if st == "ok" and alerts:
            evid.append(ev("api", f"GET repos/{c.slug}/secret-scanning/alerts?state=open", f"{len(alerts)} open alerts"))
            return res("FAIL", evid, f"{len(alerts)} open secret-scanning alerts.", confidence="high")
    if live:
        return res("FAIL", evid, f"{len(live)} committed secret candidate(s) in the working tree (redacted); revoke and rotate.", confidence="medium", needs_human=True)
    evid.append(ev("scanner", "candidates.json", f"tools: {', '.join(c.scan.get('tools_run', []))}; 0 committed secrets in tree"))
    if not hist:
        return res("NOT_VERIFIABLE", evid, "No committed secrets in the working tree.", "git history not scanned (gitleaks not installed)", "low", True)
    return res("PASS", evid, "No secrets found in the working tree or git history.", confidence="medium", needs_human=True)


def r_threat_model(c, rule):
    hits = c.find(r"(^|/)[^/]*threat[-_ ]?model[^/]*$|(^|/)THREAT[^/]*$")
    if not hits:
        return res("FAIL", [ev("file", "docs/ and repository root", "no threat-model*/THREAT* file")], "No threat model found in checked paths.", "model may be kept outside the repo", "medium", True)
    return res("MANUAL_REVIEW", [ev("file", h, "present") for h in hits[:5]], "Threat model file found; a human must confirm it names assets, threats and mitigations and is current.", "", "low", True)


def r_adr(c, rule):
    hits = c.find(r"(^|/)(adr|adrs|decisions|architecture/decisions)/[^/]+\.md$|(^|/)ADR[-_]?\d+")
    if not hits:
        return res("FAIL", [ev("file", "docs/adr, adr/, decisions/", "not found")], "No design-decision records found.", "records may be kept outside the repo", "low", True)
    return res("MANUAL_REVIEW", [ev("file", h, "present") for h in hits[:5]], "Decision records found; confirm security exceptions are recorded.", "", "low", True)


LOCKS = [(r"(^|/)package\.json$", ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"]),
         (r"(^|/)pyproject\.toml$", ["poetry.lock", "uv.lock", "pdm.lock", "requirements.txt"]),
         (r"(^|/)requirements[\w-]*\.in$", None), (r"(^|/)Pipfile$", ["Pipfile.lock"]), (r"(^|/)go\.mod$", ["go.sum"]),
         (r"(^|/)Cargo\.toml$", ["Cargo.lock"]), (r"(^|/)Gemfile$", ["Gemfile.lock"]), (r"(^|/)composer\.json$", ["composer.lock"])]


def r_lockfiles(c, rule):
    evid, missing, seen = [], [], 0
    for f in c.files:
        for rx, locks in LOCKS:
            if re.search(rx, f):
                seen += 1
                d = f.rsplit("/", 1)[0] + "/" if "/" in f else ""
                cand = [f[:-3] + ".txt"] if locks is None else [d + x for x in locks]
                hit = [x for x in cand if x in c.files]
                evid.append(ev("file", f, f"lockfile: {hit[0] if hit else 'missing'}"))
                if not hit:
                    missing.append(f)
    if not seen:
        reqs = [f for f in c.files if re.search(r"(^|/)requirements[\w-]*\.txt$", f)]
        if not reqs:
            return unverifiable("Ecosystem not recognized (no known manifest)")
        evid = [ev("file", r, "requirements file used as lock") for r in reqs]
    return res("FAIL" if missing else "PASS", evid[:8], f"{seen} manifest(s), {len(missing)} without lockfile: {', '.join(missing) or '-'}.", confidence="high")


def r_sca(c, rule):
    evid = []
    hits = c.wf_grep(r"pip-audit|npm audit|osv-scanner|snyk|dependency-review-action|trivy|safety check|govulncheck|cargo audit|dependabot")
    evid += [ev("workflow", f, line, i) for f, i, line in hits[:4]]
    if ".github/dependabot.yml" in c.files or ".github/dependabot.yaml" in c.files:
        evid.append(ev("file", ".github/dependabot.yml", "present"))
    if c.gh:
        st, _ = c.api(f"repos/{c.slug}/vulnerability-alerts")
        evid.append(ev("api", f"GET repos/{c.slug}/vulnerability-alerts", "enabled" if st == "ok" else st))
        if st == "ok":
            return res("PASS", evid, "Dependency vulnerability alerts are enabled.", confidence="high")
    if hits:
        return res("PASS", evid, "An SCA step runs in CI.", "" if c.gh else c.api_note, "medium")
    if not c.gh:
        return unverifiable(c.api_note, evid)
    return res("FAIL", evid, "Neither dependency alerts nor an SCA step in CI.", confidence="high")


def r_sla(c, rule, api_path, kind):
    prm = {**(rule.get("params") or {}), **{k: v for k, v in c.params.items() if k in (rule.get("params") or {})}}
    if any(v is None for v in prm.values()):
        return unverifiable(f"SLA params are null ({', '.join(k for k, v in prm.items() if v is None)}): the organization must define them in .devsecops/config.json ssdf_params")
    if not c.gh:
        return api_or(c)
    st, alerts = c.api(api_path)
    if st != "ok":
        return unverifiable(f"{kind} alerts unreadable ({st})")
    now = dt.datetime.now(dt.timezone.utc)
    late = []
    for a in alerts:
        sev = ((a.get("security_advisory") or {}).get("severity") or (a.get("rule") or {}).get("security_severity_level") or "").lower()
        key = {"critical": "sla_days_critical", "high": "sla_days_high"}.get(sev, "triage_sla_days")
        lim = prm.get(key)
        created = dt.datetime.fromisoformat(a["created_at"].replace("Z", "+00:00"))
        if lim is not None and (now - created).days > int(lim):
            late.append(f"#{a.get('number')} {sev} {(now - created).days}d")
    evid = [ev("api", api_path, f"{len(alerts)} open; beyond SLA: {', '.join(late)[:150] or 'none'}")]
    return res("FAIL" if late else "PASS", evid, "", confidence="high")


def r_integrity_hashes(c, rule):
    evid, bad = [], []
    for f in c.files:
        name = f.rsplit("/", 1)[-1]
        t = None
        if re.match(r"requirements[\w-]*\.txt$", name) or name in ("package-lock.json", "poetry.lock", "Cargo.lock", "Pipfile.lock", "go.sum", "uv.lock"):
            t = (c.root / f).read_text(encoding="utf-8", errors="ignore")
        if t is None:
            continue
        has = {"go.sum": True}.get(name) or bool(re.search(r"--hash=sha256:|\"integrity\":|checksum = |\"hashes\":|hash = \"sha256", t))
        evid.append(ev("file", f, "integrity hashes present" if has else "no hashes"))
        if not has:
            bad.append(f)
    if not evid:
        return unverifiable("Ecosystem has no recognized lockfile")
    return res("FAIL" if bad else "PASS", evid[:8], f"{len(bad)} lockfile(s) without integrity hashes.", confidence="high")


def r_linters(c, rule):
    cfg = c.find(r"(^|/)(ruff\.toml|\.ruff\.toml|\.flake8|\.pylintrc|\.eslintrc[\w.]*|eslint\.config\.\w+|\.prettierrc[\w.]*|\.golangci\.ya?ml|rustfmt\.toml|\.editorconfig|\.pre-commit-config\.yaml)$")
    for f in c.find(r"(^|/)pyproject\.toml$"):
        if re.search(r"^\[tool\.(ruff|black|flake8|pylint|isort)", (c.root / f).read_text(encoding="utf-8", errors="ignore"), re.M):
            cfg.append(f)
    ci = c.wf_grep(r"\b(ruff|eslint|flake8|black|prettier|golangci-lint|pylint|clippy|rustfmt)\b")
    evid = [ev("file", f, "linter/formatter config") for f in cfg[:4]] + [ev("workflow", f, line, i) for f, i, line in ci[:3]]
    if not cfg:
        return res("FAIL", [ev("file", ".", "no linter/formatter configuration found")], "No linter/formatter configuration.", confidence="medium")
    enforced = bool(ci) or ".pre-commit-config.yaml" in c.files
    return res("PASS" if enforced else "FAIL", evid, "Configured and enforced in CI/pre-commit." if enforced else "Configured but not enforced in CI or pre-commit.", confidence="medium")


def r_toolchain(c, rule):
    hits = c.wf_grep(r"(python|node|go|java|dotnet)-version:\s*\S+") + [(f, 1, (c.root / f).read_text(encoding="utf-8", errors="ignore").strip()[:40])
                                                                         for f in c.find(r"(^|/)(\.python-version|\.nvmrc|\.tool-versions|\.node-version)$")]
    hits += [(f, 1, line) for f in c.find(r"(^|/)Dockerfile$") for line in (c.root / f).read_text(encoding="utf-8", errors="ignore").splitlines() if line.startswith("FROM")][:3]
    evid = [ev("workflow" if f.startswith(".github") else "file", f, line, i) for f, i, line in hits[:6]]
    if not hits:
        return res("FAIL", [ev("file", ".github/workflows, version files, Dockerfile", "no explicit toolchain version")], "Toolchain versions are not pinned.", "", "low", True)
    return res("MANUAL_REVIEW", evid, "Explicit toolchain versions found; a human must confirm they are within the supported range.", "support status not verified", "low", True)


def r_hardening(c, rule):
    native = [f for f in c.files if re.search(r"\.(c|cc|cpp|h|hpp|rs|go)$|(^|/)(Makefile|CMakeLists\.txt|build\.gradle|Cargo\.toml)$", f)]
    if not native:
        return res("NOT_APPLICABLE", [ev("file", ".", "no native code or build tool with security options")], "No native compilation (applicable_if false).", confidence="high")
    return manual(rule, [ev("file", f, "native build input") for f in native[:5]])


def r_sast(c, rule):
    hits = c.wf_grep(r"codeql|semgrep|bandit|sonar|snyk code|gosec|brakeman|spotbugs|checkmarx")
    evid = [ev("workflow", f, line, i) for f, i, line in hits[:5]]
    if c.gh:
        st, an = c.api(f"repos/{c.slug}/code-scanning/analyses?per_page=1")
        evid.append(ev("api", f"GET repos/{c.slug}/code-scanning/analyses", f"{len(an) if st == 'ok' else st}"))
        if st == "ok" and an:
            return res("PASS", evid, "Code scanning analyses exist.", confidence="high")
    if hits:
        return res("PASS", evid, "A SAST step runs in CI.", confidence="medium")
    return res("FAIL", evid or [ev("workflow", f, "no SAST step") for f in c.workflows], "No SAST configured.", "" if c.gh else c.api_note, "medium")


def r_peer_review(c, rule):
    if not c.gh:
        return api_or(c)
    eff, evid, lim = c.branch_rules()
    need = int((rule.get("params") or {}).get("min_approvals", 1))
    ok = eff["approvals"] >= need
    return res("PASS" if ok else "FAIL", evid, f"Required approvals: {eff['approvals']} (minimum {need}).", "; ".join(lim), "high" if not lim else "medium")


def r_tests_ci(c, rule):
    hits = c.wf_grep(r"pytest|npm (run )?test|go test|mvn (-\S+ )*test|gradle test|dotnet test|cargo test|phpunit|rspec")
    pr = any(re.search(r"\bpull_request\b", t) for t in c.workflows.values())
    evid = [ev("workflow", f, line, i) for f, i, line in hits[:4]]
    if not hits:
        return res("FAIL", [ev("workflow", f, "no test step") for f in c.workflows] or [ev("file", ".github/workflows/", "absent")], "No automated tests in CI.", confidence="medium")
    sec = c.wf_grep(r"zap|dast|fuzz|nuclei|schemathesis|atheris")
    return res("MANUAL_REVIEW", evid + [ev("workflow", f, line, i) for f, i, line in sec[:2]],
               f"Tests run in CI ({'on pull requests' if pr else 'not on pull requests'}); security tests/DAST/fuzzing: {'present' if sec else 'none found'}. A human must judge whether the app type warrants more.",
               "", "low", True)


def r_scheduled(c, rule):
    scans = [f for f, t in c.workflows.items() if re.search(r"codeql|semgrep|bandit|pip-audit|npm audit|osv|trivy|snyk|gitleaks|zizmor|sonar", t, re.I)]
    if not scans:
        return unverifiable("No scan workflows")
    sched = [f for f in scans if re.search(r"^\s*schedule\s*:", c.workflows[f], re.M)]
    evid = [ev("workflow", f, "schedule: present" if f in sched else "runs only on push/PR") for f in scans]
    return res("PASS" if sched else "FAIL", evid, "", confidence="high")


def r_security_md(c, rule):
    paths = ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"]
    found = [p for p in paths if p in c.files]
    if not found:
        return res("FAIL", [ev("file", p, "not found") for p in paths], "No vulnerability disclosure policy.", confidence="high")
    t = (c.root / found[0]).read_text(encoding="utf-8", errors="ignore")
    chan = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+|https?://\S+|security advisor|report a vulnerability", t, re.I)
    return res("PASS" if chan else "FAIL", [ev("file", found[0], chan.group(0) if chan else "no reporting channel")], "", confidence="medium")


def r_pvr(c, rule):
    if not c.gh:
        return api_or(c)
    st, d = c.api(f"repos/{c.slug}/private-vulnerability-reporting")
    if st != "ok" or "enabled" not in d:
        return unverifiable(f"Endpoint unavailable ({st})")
    return res("PASS" if d["enabled"] else "FAIL", [ev("api", f"GET repos/{c.slug}/private-vulnerability-reporting", f"enabled={d['enabled']}")], "", confidence="high")


def r_advisories(c, rule):
    if not c.gh:
        return api_or(c)
    st, adv = c.api(f"repos/{c.slug}/security-advisories?per_page=20")
    if st != "ok":
        return unverifiable(f"advisories unreadable ({st})")
    return manual(rule, [ev("api", f"GET repos/{c.slug}/security-advisories", f"{len(adv)} advisories")],
                  f"{len(adv)} published advisories; a human must confirm whether fixed vulnerabilities shipped without one.")


def r_eol(c, rule):
    return manual(rule, [ev("file", ".devsecops/out/sbom.cdx.json", "component inventory available")] if (c.root / ".devsecops/out/sbom.cdx.json").exists() else [],
                  "Registry EOL/deprecation data is not queried by the kit; review the SBOM's direct dependencies.")


def r_secure_defaults(c, rule):
    cfgs = c.find(r"(^|/)(settings|config)\.py$|(^|/)\.env\.example$|(^|/)appsettings\.json$|(^|/)config/[^/]+\.(ya?ml|json)$")
    return manual(rule, [ev("file", f, "default configuration") for f in cfgs[:5]],
                  "Default configuration is versioned; a human must confirm each security-relevant setting is documented.")


CHECKS = {
    "SSDF.PS.1.1.01": r_branch_protection, "SSDF.PS.1.1.02": r_codeowners, "SSDF.PS.1.1.03": r_signing,
    "SSDF.PS.1.1.04": r_collaborators, "SSDF.PS.1.1.05": r_code_signing, "SSDF.PS.1.1.06": r_workflow_perms,
    "SSDF.PS.2.1.01": r_release_integrity, "SSDF.PS.3.1.01": r_tag_protection, "SSDF.PS.3.2.01": r_sbom_release,
    "SSDF.PS.3.2.02": r_provenance, "SSDF.PO.3.2.01": r_pipelines_as_code, "SSDF.PO.3.2.02": r_pinned,
    "SSDF.PO.3.3.01": r_retained_evidence, "SSDF.PO.5.1.01": r_org_mfa, "SSDF.PO.5.1.02": r_untrusted_pr,
    "SSDF.PO.5.1.03": r_secret_scanning, "SSDF.PO.5.1.04": r_secrets_tree, "SSDF.PW.1.1.01": r_threat_model,
    "SSDF.PW.1.2.01": r_adr, "SSDF.PW.4.1.01": r_lockfiles, "SSDF.PW.4.4.01": r_sca,
    "SSDF.PW.4.4.02": lambda c, r: r_sla(c, r, f"repos/{c.slug}/dependabot/alerts?state=open&per_page=100", "dependabot"),
    "SSDF.PW.4.4.03": r_integrity_hashes, "SSDF.PW.4.4.04": r_eol, "SSDF.PW.5.1.01": r_linters,
    "SSDF.PW.6.1.01": r_toolchain, "SSDF.PW.6.2.01": r_hardening, "SSDF.PW.7.2.01": r_sast,
    "SSDF.PW.7.2.02": r_peer_review,
    "SSDF.PW.7.2.03": lambda c, r: r_sla(c, r, f"repos/{c.slug}/code-scanning/alerts?state=open&per_page=100", "code-scanning"),
    "SSDF.PW.8.2.01": r_tests_ci, "SSDF.PW.9.2.01": r_secure_defaults, "SSDF.RV.1.2.01": r_scheduled,
    "SSDF.RV.1.3.01": r_security_md, "SSDF.RV.1.3.02": r_pvr, "SSDF.RV.2.2.01": r_advisories,
}


# ---------------------------------------------------------------- run
def finalize(rule, r):
    """Enforce the contract on one result (R2, R3, R5, R7, R10)."""
    v = r["verdict"]
    if v in ("PASS", "FAIL") and not r["evidence"]:
        r.update(verdict="NOT_VERIFIABLE", limits=r["limits"] or "no evidence retrieved this session", confidence="low")
    if r["verdict"] == "NOT_VERIFIABLE" and not r["limits"]:
        r["limits"] = "insufficient evidence"
    if rule.get("derivation") == "inferred" and r["confidence"] == "high" and not any(e["type"] in ("api", "workflow", "file") for e in r["evidence"]):
        r["confidence"] = "medium"
    reasoning = CLAIM.sub("[claim removed]", redact(r["reasoning"]))[:600]
    f = {"rule_id": rule["id"], "verdict": r["verdict"], "severity": rule.get("severity", "info"), "confidence": r["confidence"],
         "derivation": rule.get("derivation", "direct"), "evidence": r["evidence"][:10], "limits": r["limits"][:600],
         "needs_human": bool(r["needs_human"] or r["verdict"] in ("MANUAL_REVIEW", "NOT_VERIFIABLE"))}
    if reasoning:
        f["reasoning"] = reasoning
    if rule.get("fix"):
        f["remediation"] = f"Suggestion: {rule['fix']}"
    return f


def run(root: Path, use_api: bool):
    cat = load_catalog()
    c = Ctx(root, use_api)
    findings = []
    for rule in cat["rules"]:
        fn = CHECKS.get(rule["id"])
        try:
            r = fn(c, rule) if fn else manual(rule)
        except Exception as e:  # a failing check must never become a PASS
            r = unverifiable(f"check error: {type(e).__name__}: {str(e)[:120]}")
        findings.append(finalize(rule, r))
    for q in cat.get("manual_questions", []):
        findings.append({"rule_id": q["id"], "verdict": "MANUAL_REVIEW", "severity": "info", "confidence": "low",
                         "derivation": "direct", "evidence": [], "reasoning": f"{q['question']} Expected evidence: {q['evidence']}."[:600],
                         "limits": "Requires a human answer", "needs_human": True})
    report = {"meta": {"repo": c.slug or root.name, "commit_sha": c.sha if re.fullmatch(r"[0-9a-f]{7,40}", c.sha) else "0000000",
                       "run_at": NOW, "catalogs": [{"name": cat["catalog"], "version": str(cat["version"])}]},
              "findings": findings}
    out = root / ".devsecops" / "out"
    out.mkdir(parents=True, exist_ok=True)
    (out / "ssdf-report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")

    auto = [f for f in findings if not f["rule_id"].endswith(".M")]
    totals = {k: sum(1 for f in auto if f["verdict"] == k) for k in ("PASS", "FAIL", "NOT_VERIFIABLE", "NOT_APPLICABLE", "MANUAL_REVIEW")}
    checked = totals["PASS"] + totals["FAIL"]
    titles = {r["id"]: r["title"] for r in cat["rules"]}
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    fails = sorted((f for f in auto if f["verdict"] == "FAIL"), key=lambda f: sev_rank[f["severity"]])
    summary = {"catalog": f"{cat['catalog']} {cat['version']} ({cat.get('source', '')})", "repo": report["meta"]["repo"],
               "commit": report["meta"]["commit_sha"], "api": c.api_note or "GitHub API queried",
               "totals": totals, "manual_questions": len(cat.get("manual_questions", [])),
               "headline": f"{totals['PASS']} of {checked} checks passed ({len(auto)} rules: {totals['NOT_VERIFIABLE']} not verifiable, "
                           f"{totals['MANUAL_REVIEW']} need human review, {totals['NOT_APPLICABLE']} not applicable) + "
                           f"{len(cat.get('manual_questions', []))} manual questions. This is not a compliance statement.",
               "fails": [{"rule_id": f["rule_id"], "title": titles.get(f["rule_id"], ""), "severity": f["severity"],
                          "reasoning": f.get("reasoning", ""), "fix": f.get("remediation", "")} for f in fails],
               "rules": [{"rule_id": f["rule_id"], "title": titles.get(f["rule_id"], ""), "verdict": f["verdict"],
                          "severity": f["severity"]} for f in auto]}
    (out / "ssdf.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"ssdf: {summary['headline']}")
    for f in fails[:8]:
        print(f"  FAIL {f['severity']:8} {f['rule_id']}: {titles.get(f['rule_id'], '')}")
    if c.api_note:
        print(f"note: {c.api_note}")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if args[:1] == ["compile"]:
        return cmd_compile()
    run(Path(args[0] if args else ".").resolve(), "--no-api" not in sys.argv)


if __name__ == "__main__":
    main()
