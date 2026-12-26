# DevSecOps Kit (Claude Code plugin) — v0.2.0

Portable, evidence-based, domain-aware security assessment for any codebase. Install once; per project you maintain
`.devsecops/PROJECT_CONTEXT.md` and pick a **domain profile** (fintech, defense-aerospace, health, media-streaming,
saas-multitenant, ics-iot, ecommerce) so findings are judged by what matters in that field.

Full documentation (Spanish): [`../USER_GUIDE.md`](../USER_GUIDE.md) (every command and process) ·
[`../docs/QUE_HACE.md`](../docs/QUE_HACE.md) (what it is, architecture) ·
[`../docs/CONTROLES_DE_SEGURIDAD.md`](../docs/CONTROLES_DE_SEGURIDAD.md) (every check, per component) ·
[`../docs/CONFIGURACION.md`](../docs/CONFIGURACION.md) (every configurable file and key).

## What it is — and is not

| Use | Verdict |
|---|---|
| Startups / SaaS / internal apps | Triage and review assistant, usable as a CI gate on trusted branches |
| Enterprise / large applications | Pre-screening and business-logic review layer alongside enterprise SAST/SCA; shard large repos |
| Regulated finance / health | Supplementary activity; **never compliance evidence** on its own |
| Defense / aerospace / critical infrastructure | Developer-side pre-screen only, and only where AI-assisted review and the model hosting are authorized. Not a qualified tool (DO-330), not IV&V, not RMF/ATO evidence. As of Nov 2026 the US DoD has designated Anthropic a supply-chain risk; check status before any DoD work. |

## Install

```bash
claude --plugin-dir /path/to/KIT_DevSecOps/devsecops                   # one session
claude plugin marketplace add /path/to/KIT_DevSecOps                    # persistent
claude plugin install devsecops@devsecops-local
```
Requirements: Python 3.9+. Scanners (more installed = more coverage; missing ones are reported as gaps, never faked):
`pip install semgrep bandit pip-audit` · gitleaks · osv-scanner · trivy · npm.

Per project (recommended, `/devsecops:init` offers it): copy `templates/settings.json` → `.claude/settings.json`
(permission deny rules — the primary control) and add `templates/CODEOWNERS` entries so `.devsecops/` changes need owner review.

## Commands

| Command | What it does |
|---|---|
| `/devsecops:init` | Creates `.devsecops/`, detects stack, asks domain/exposure/data/AI-constraints, drafts PROJECT_CONTEXT |
| `/devsecops:assess [scope]` | Scanners → recon → AppSec + platform reviewers (parallel) → mechanical checks → constrained verifier → register + reports |
| `/devsecops:review <paths\|feature\|changes>` | Focused, cheaper review; out-of-scope findings are carried forward untouched |
| `/devsecops:threat-model <feature>` | STRIDE + domain abuse cases mapped to real controls → requirements + tests |
| `/devsecops:fix <DSO-id>` | Test-first remediation of one finding |
| `/devsecops:report [status\|gate\|accept id\|false-positive id]` | Status, CI gate, human risk decisions |
| `/devsecops:standards-profile [packs\|generate\|validate\|approve\|export] <pack>` | Profile for an external standard pack (PCI SSS, PCI Secure SLC…) |

## Progressive mode (recommended for real projects, CI and low-memory machines)

```bash
python devsecops/scripts/pipeline.py <project> --max-loc 3000 --budget 4      # resumable; rerun to continue
python devsecops/scripts/pipeline.py <project> --fresh                        # start over
```
Runs short-lived steps (independent ones in parallel, `pipeline.jobs`) — scan → sbom → plan (risk-ranked shards) → recon → appsec per shard → platform →
prepare → verifier in batches → finalize → summary → render (ASVS/pack batches get their exact requirement text and
profile rows on stdin) — each LLM step a separate `claude -p --agent` process
that exits when done. Every step checkpoints to `.devsecops/out/state.json` (status, cost, errors); after an
interruption (memory, timeout, budget) the same command resumes at the failed step. `/devsecops:assess` remains the
interactive, single-session variant for small repos.

Phase 2 utilities (also usable alone): `sbom.py` (CycloneDX 1.5 from lockfiles, or syft) · `plan.py` (risk-ranked
shards, `--changed-since <ref>` for incremental reviews) · `trace.py` (hook that records which files agents opened).

## Supply-chain & SSDF control review (NIST SP 800-218 + SSC notes)

`references/ssdf/` holds the control catalog kit verbatim (39 rules + 19 manual questions, reviewer contract, report and
rule schemas, validator). `scripts/ssdf.py` implements the reviewer contract deterministically — no LLM:
repository files (workflows, CODEOWNERS, SECURITY.md, lockfiles, hashes, linters) plus GitHub settings through the `gh`
CLI (branch rules, signing, secret scanning, releases, tag rulesets, Dependabot, code scanning, private reporting).

- Verdicts: PASS / FAIL / NOT_VERIFIABLE / NOT_APPLICABLE / MANUAL_REVIEW; PASS/FAIL only with evidence retrieved in this
  run; unreadable settings → NOT_VERIFIABLE with limits; null SLAs are never invented (set `ssdf_params` in
  `.devsecops/config.json`, e.g. `{"sla_days_critical": 7, "sla_days_high": 30, "triage_sla_days": 14}`).
- Output `ssdf-report.json` validates with the catalog's own `tools/validate.py`; reports show "N of M checks passed"
  — never a compliance claim. Runs in the pipeline as the `ssdf` step, or alone: `python scripts/ssdf.py . [--no-api]`.
- Editing the YAML catalog requires `python scripts/ssdf.py compile` (pyyaml); the kit refuses a stale compiled copy.

## DAST, ZAP and CodeQL (no paid services required)

| Module | Enable in `.devsecops/config.json` | Notes |
|---|---|---|
| **DAST** (`scripts/dast.py`) — **on by default** | default target `http://127.0.0.1:8000`; set `"dast": {"targets": [...]}`. Remote targets also need `authorized_by` + `authorized_on`; disable with `"enabled": false` or `--no-dast` | Passive only (GET/HEAD/OPTIONS/TRACE, no payloads): headers, cookies, CORS, exposed docs, TRACE, HTTP→HTTPS on APIs, TLS versions, error leakage. Production targets refused unless `allow_production`. Results feed the register and settle runtime ASVS items (3.3.x, 3.4.x, 4.1.x, 12.1.1, 13.4.4/5, 14.3.2, 16.5.1). |
| **ZAP baseline** (inside DAST) — **on by default** | needs Docker running; otherwise recorded as not run. Disable with `"zap": {"enabled": false}` | Free/open source, runs in Docker; `baseline` is passive. `api`/`full` (active) are never run against production. |
| **CodeQL** — opt-in | `"scanners": {"codeql": true}, "codeql": {"license_ack": "open-source\|academic\|ghas"}` | Runs locally on the checked-out files (database create + security-extended suite); nothing is uploaded. CLI terms: free for OSI open source and academic research, otherwise requires GitHub Advanced Security. |

**Which DAST URL?** A local run of the app (`http://127.0.0.1:<port>`) tests the application layer (headers set by the
framework, cookies, CORS, docs, errors). The deployed edge (e.g. Cloudflare/staging HTTPS URL) is needed for what the
edge adds: HSTS, TLS versions, caching, headers injected by a proxy/Worker. Configure both as separate targets; never
production without explicit authorization.

**Models and pipeline defaults** are per project too: `"models"` (recon/review/asvs/verify_high/verify_other/summary,
default `opus`) and `"pipeline"` (max_loc, budget_per_step, verify_batch, timeout_minutes). CLI flags override them.

## OWASP ASVS 5.0.0 verification (project-specific)

The kit ships the verbatim ASVS 5.0.0 library (`references/asvs/5.0.0/`, 345 requirements, CC BY-SA 4.0, integrity-checked
by `MANIFEST.sha256`). Per project:

1. `/devsecops:asvs-profile` — follows the library's workflow (profile the app → fix the level → applicability map →
   judge each requirement: applicable / delegated / conditional / not_applicable / needs_info, with owner and reason) and
   writes `.devsecops/requirements/asvs-profile.md`. `asvs.py skeleton` guarantees completeness; `asvs.py validate`
   rejects invented ids, wrong levels and gaps, and warns when PROJECT_CONTEXT changed. A hand-made profile can be
   imported (`asvs.py import <file.md> .`).
2. A human reviews and approves it (`asvs.py approve --by "<name>"`); agents cannot modify it (guard hook).
3. Every pipeline run verifies it: backend-owned requirements are checked in code by `asvs-verifier` per chapter batch;
   others become manual-evidence items. `asvs.py score` accepts PASS/FAIL only with verifiable code evidence (or a search
   trail for absence). Reports gain an **ASVS posture** section; failing requirements also appear as findings tagged `asvs`.

## External standard packs (PCI SSS, PCI Secure SLC, …) — opt-in

Standards whose text cannot be redistributed or that only apply in one context are installed by each user as packs in
`ExternalLibraries/<pack>/` (git-ignored, never shipped; format in `ExternalLibraries/README.md`). A human reviews and
seals a pack (`standards.py seal`, hashes in `MANIFEST.sha256`). Per project, `/devsecops:standards-profile generate <pack>`
asks the pack's applicability **gates** (e.g. PCI SSS modules A–D), writes `.devsecops/requirements/<pack>-profile.md`
and, once approved, every pipeline run verifies it with `standards-verifier` — same evidence rules as ASVS. Requirements
not verifiable in code become manual-evidence items; `standards.py export <pack>` writes them as CSV for a GRC tool.
Projects without a profile are unaffected.

## Outputs (`.devsecops/out/`)

| File | For | Purpose |
|---|---|---|
| `findings.json` | agents, CI | Source of truth: stable IDs, trend (new/persisting/unconfirmed/carried), status, decisions, run manifest |
| `report.html` | stakeholders | Self-contained dashboard (strict CSP, all content escaped) |
| `REPORT.md` | developers | Executive summary → remediation plan → coverage → findings → open questions → appendices |
| `findings.sarif` | IDEs, code scanning | SARIF 2.1.0 |
| `sbom.cdx.json` | supply chain, procurement | CycloneDX 1.5 inventory with purls and hashes |
| `ssdf-report.json` | auditors | Per-control SSDF/supply-chain verdicts with evidence (catalog schema) |
| `asvs.json` | auditors, leads | Per-requirement ASVS verdicts with exact text, evidence and search trail |
| `shards.json`, `state.json` | operators | Risk-ranked review plan; per-step progress, cost and errors |
| `../history/run-*.json` | audit, trend | Append-only snapshots, each hashing the previous one (tamper-evident chain) |

## Trust model — what is enforced mechanically (not by prompts)

| Risk | Control | Where |
|---|---|---|
| Hallucinated findings | Evidence must be verbatim, contiguous, ≥20 chars, at the cited line, in `location.file`; or a real scanner candidate | `findings.py prepare` |
| Real issues silently dropped | High/critical scanner hits must be referenced, dismissed with reason, or auto-promoted; secrets & dependency CVEs always promoted | `findings.py prepare` |
| Verifier talked out of a finding | Drop requires counter-evidence that passes the snippet check and isn't a comment; high/critical lowered max one level | `findings.py finalize` |
| False "resolved" | Resolved only when evidence is gone from code (hash-checked); scoped runs never resolve out-of-scope findings | `findings.py finalize` |
| Suppression via PR | Decisions need owner, reason, ISO expiry ≤12 months, fingerprint key; changes to human-owned inputs are flagged | `findings.py`, CODEOWNERS |
| Secrets leaking into reports | Redaction everywhere; evidence re-verified via hashes | `scan.py`, `findings.py` |
| Report injection | HTML fully escaped + CSP; Markdown escaped with dynamic fences | `findings.py render` |
| Agent misuse (prompt injection) | Agents have no shell; each writes only its own file; human-owned files protected; secret reads/destructive commands blocked; fail-closed | `guard.py` hook + `settings.json` |
| Malicious repo vs scanner | No link following, no binaries from the scanned tree, no `shell=True` | `scan.py` |

Regression suite: `python -m unittest discover -s tests -v` (encodes every red-team attack).

## CI usage (trusted branches only)

```bash
claude -p "/devsecops:review changes" --plugin-dir ./devsecops --permission-mode dontAsk \
  --allowedTools "Read,Grep,Glob,Write,Agent,Bash(python *scripts/scan.py*),Bash(python *scripts/findings.py*)" \
  --max-budget-usd 5
python devsecops/scripts/findings.py gate . --fail-on high --strict
```
Do not run the LLM steps on untrusted fork PRs with secrets available; run only `scan.py` + `gate` there.

## Known limits (roadmap)

- Coverage: one assess pass reviews a slice of large repos — shard by component; `coverage` says what was not reviewed.
- Languages: strong for Python/JS/TS; other languages rely on semgrep/osv/trivy + LLM review. Planned: gosec, govulncheck,
  cargo-audit, Brakeman, FindSecBugs, cppcheck/clang-tidy, hadolint, zizmor, Syft SBOM.
- Reproducibility: tool versions, git commit and input hashes are recorded; model IDs and prompt hashes are not yet.
- No signed evidence or authenticated sign-off yet (needed for regulated/high-assurance programs).
- Accuracy is not yet benchmarked (planned: OWASP Benchmark, Juice Shop, crAPI, CVE before/after pairs).
