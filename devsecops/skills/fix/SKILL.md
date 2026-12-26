---
name: fix
description: Remediate one finding from the register (test-first, minimal change, verified).
disable-model-invocation: true
argument-hint: "<DSO-id>"
---

Remediate finding: $ARGUMENTS

Load `devsecops:core` rules if not in context.

1. Validate the argument looks like `DSO-` followed by digits; otherwise stop. Load the finding by passing the ID as a program argument (never interpolate it into code):
   `python -c "import json,sys;r=json.load(open('.devsecops/out/findings.json',encoding='utf-8'));print(json.dumps([f for f in r['findings'] if f['id']==sys.argv[1]],indent=1))" "<the DSO id>"`
   If not found, stop.
2. Re-read the cited code. If the issue no longer exists, say so and stop.
3. **Plan** (show the user before editing): files to change, callers/APIs/schemas affected, compatibility and data-migration impact, whether it touches authn/authz, money/value, safety, sensitive data, or audit. If the fix needs a business decision (limits, roles, approval rules), ask — do not choose.
4. **Test first:** write the regression test from the finding's `test` field (negative case: the attack must fail) and run it to confirm it fails for the right reason. Synthetic data only. Use the commands from PROJECT_CONTEXT §4.
5. **Minimal fix:** smallest coherent change, following existing project patterns. Never weaken validation, authorization, constraints, tests or logging to make something pass. No unrelated refactors.
6. **Verify:** run the new test, then the relevant suite and lint/type checks from PROJECT_CONTEXT. Run `python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" . --keep-intermediate` and confirm no new candidates in changed files.
7. **Report:** changed files, commands run with results, skipped checks, residual risk. The register marks the finding resolved on the next review of that scope only when its evidence is gone from the code. Never edit findings.json or decisions.json by hand.
