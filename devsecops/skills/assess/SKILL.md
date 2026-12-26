---
name: assess
description: Full DevSecOps assessment of the project — scanners, attack-surface recon, parallel AppSec and platform reviewers, adversarial verification, and a tracked findings register with HTML/Markdown/SARIF reports.
disable-model-invocation: true
argument-hint: "[scope: full | path(s) | feature name]"
---

Run a DevSecOps assessment. Scope: "$ARGUMENTS" (if empty, scope is `full`).

You are the orchestrator. Keep your own context small: never paste agent outputs or large JSON into the conversation; agents and scripts communicate through files under `.devsecops/out/`. Use `python` (or `python3` if unavailable) for scripts.

**Running kit scripts:** use the **Bash** tool with the command exactly as written below — one script per call, no `cd` prefix, no `&&` chains, not PowerShell. The session is already in the project root. If a script call is denied, stop and tell the user which permission is missing (e.g. `Bash(python *)`); never simulate a script's output. Inspect files with Read/Glob/Grep, never with shell commands (`ls`, `cat`…): those may be denied. A denial of some other command does **not** mean the kit scripts are blocked — always try the script call itself, and stop only if *that* call is denied.

## Steps

1. **Preflight.** If `.devsecops/PROJECT_CONTEXT.md` is missing, stop and tell the user to run `/devsecops:init`. If it declares no domain profile or still has many placeholders, continue but state that severity calibration will be weaker. If PROJECT_CONTEXT §1 says source code may not be sent to the model provider, **stop** and tell the user.
   For anything beyond a small repository (more than ~3,000 source LOC — check with `python "${CLAUDE_PLUGIN_ROOT}/scripts/plan.py" .`), recommend the progressive pipeline instead of this single session: `python "${CLAUDE_PLUGIN_ROOT}/scripts/pipeline.py" .` — it shards by risk, runs independent agent steps in parallel (`--jobs 1` for low memory), waits out usage limits and resumes after interruptions. Don't pretend one pass covers a large codebase.
   If `.devsecops/requirements/asvs-profile.md` exists, the progressive pipeline also verifies it (one `devsecops:asvs-verifier` per chapter batch, then `asvs.py score`); in this single-session mode, mention that ASVS verification runs only in the pipeline (`pipeline.py . --asvs-only` to run just that part).
2. **Scan (deterministic).** `python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" .` — prints a short summary; do not open the raw tool files.
3. **Recon.** Launch the `devsecops:recon` agent (foreground). Prompt: "Map the attack surface for scope: <scope>. Write .devsecops/out/inventory.md."
4. **Review (parallel).** In one message launch both, passing the scope:
   - `devsecops:appsec-reviewer` → writes `.devsecops/out/parts/appsec.json`
   - `devsecops:platform-reviewer` → writes `.devsecops/out/parts/platform.json`
   For a scope that is a single feature or path with no infra/CI files, skip the platform reviewer.
5. **Mechanical check.** `python "${CLAUDE_PLUGIN_ROOT}/scripts/findings.py" prepare . --scope "<scope>"` where `<scope>` is `full` or comma-separated path prefixes (a feature name must be resolved to its paths first). This rejects unverifiable findings and auto-promotes unhandled scanner results. If findings were rejected **only** for schema/enum/format errors (the message lists allowed values), correct just those fields in the part file — never the evidence, title or severity — and rerun prepare once. Evidence failures stay rejected.
6. **Verify.** If the draft has findings, launch `devsecops:verifier` (foreground) → writes `parts/_verdicts.json`.
7. **Finalize.** `python "${CLAUDE_PLUGIN_ROOT}/scripts/findings.py" finalize .` (stable DSO IDs, human decisions, scope-aware resolution, tamper-evident history, reports).
8. **Executive summary.** Read only the `stats`, finding `id/severity/title/category`, and `coverage` from `.devsecops/out/findings.json` (e.g. with a short python one-liner). Write `.devsecops/out/parts/_summary.json`:
   ```json
   {"scope": "<scope>",
    "posture": "2–4 sentences in business terms: overall risk, what an attacker could realistically do, what is solid",
    "top_risks": ["≤5 items, each naming DSO ids and the business consequence"],
    "strengths": ["≤5 controls verified as working"]}
   ```
   Then `python "${CLAUDE_PLUGIN_ROOT}/scripts/findings.py" render .`
9. **Report to the user** (≤ 15 lines): counts by severity, new/resolved since last run, top 3 risks with IDs, warnings from `meta.warnings`, biggest coverage gaps (including missing scanners and install hints), number of open questions, and paths to `.devsecops/out/report.html` and `REPORT.md`. Suggest `/devsecops:fix DSO-xxx` for the highest-priority quick win.

If any step fails, stop, show the error, and do not fabricate the missing output.
