---
name: review
description: Fast, focused security review of specific files, a feature, or uncommitted changes — cheaper than a full assessment. Use when the user asks to security-check a change, file, or feature.
argument-hint: "<path(s) | feature name | changes>"
---

Focused security review. Target: $ARGUMENTS

Load the `devsecops:core` skill rules if they are not already in context (they include reading PROJECT_CONTEXT and its domain profile). Use `python` (or `python3`).

**Running kit scripts:** use the **Bash** tool with the command exactly as written below — one script per call, no `cd` prefix, no `&&` chains, not PowerShell. The session is already in the project root. If a script call is denied, stop and tell the user which permission is missing (e.g. `Bash(python *)`); never simulate a script's output. Inspect files with Read/Glob/Grep, never with shell commands (`ls`, `cat`…): those may be denied. A denial of some other command does **not** mean the kit scripts are blocked — always try the script call itself, and stop only if *that* call is denied.

1. **Resolve scope to path prefixes.** Paths → those files plus direct callers/callees. Feature name → locate its entry points via Grep, then list the files. `changes` → if the project is a git repository, the files in `git diff --name-only` and `git diff --cached --name-only`; otherwise ask the user for paths. Keep the list as `SCOPE` (comma-separated).
2. **Scanners.** `python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" .` — then consider only candidates in `.devsecops/out/candidates.json` whose `file` is in `SCOPE`.
3. **Review** the scope yourself using the method in the `devsecops:appsec-reviewer` agent (domain invariants and abuse cases → authz → injection → data exposure → tokens → exceptional conditions); consult `${CLAUDE_PLUGIN_ROOT}/references/checklist-appsec.md` / `checklist-platform.md` only for relevant sections.
4. **Write** `.devsecops/out/parts/review.json` (`findings`, `coverage`, `open_questions`, `dismissed_candidates`), following the core evidence rules exactly.
5. `python "${CLAUDE_PLUGIN_ROOT}/scripts/findings.py" prepare . --scope "SCOPE"` — read the rejected list; fix evidence you got wrong (copy exact lines) and rerun, or drop the finding.
6. If any finding is high or critical, launch `devsecops:verifier`; otherwise self-verify each against the code (real mitigations in code, reachable?) and write `parts/_verdicts.json` in the verifier format.
7. `python "${CLAUDE_PLUGIN_ROOT}/scripts/findings.py" finalize .` — out-of-scope findings are carried forward untouched.
8. Write `parts/_summary.json` with `"posture"` (2 sentences) and run `findings.py render .`.
9. Reply with a compact table (ID, severity, title, location), one line per finding on the fix, and the report path. If nothing was found, say what was checked (coverage) — never "it's secure".
