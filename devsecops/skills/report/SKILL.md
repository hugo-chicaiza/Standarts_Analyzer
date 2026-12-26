---
name: report
description: Show the current DevSecOps findings register status, re-render reports, run the CI gate, or record a human risk decision (accept / false-positive) for a finding.
disable-model-invocation: true
argument-hint: "[status | gate | accept <DSO-id> | false-positive <DSO-id>]"
---

Request: "$ARGUMENTS" (if empty, `status`). Use `python` (or `python3`).

- **status**: `python "${CLAUDE_PLUGIN_ROOT}/scripts/findings.py" render .`, then summarize `.devsecops/out/findings.json` (`meta.warnings`, `stats`, open findings id/severity/title/trend) in ≤ 12 lines with the report paths.
- **gate**: `python "${CLAUDE_PLUGIN_ROOT}/scripts/findings.py" gate .` (add `--strict` to also fail on warnings such as disabled scanners or changed human-owned inputs). Report PASS/FAIL with blocking IDs and any decisions suppressing high/critical findings.
- **accept <id>** / **false-positive <id>**: this is a human decision. Ask the user for: owner (name/role of the accountable person), reason (≥ 10 chars; for accept, the compensating control), and expiry date (ISO `YYYY-MM-DD`, at most 12 months ahead; required for both). Read the finding's `fingerprint` from findings.json. Show the exact entry and get explicit confirmation, then append to `.devsecops/decisions.json`:
  `{"id": "<DSO-id>", "fingerprint": "<16 hex>", "status": "accepted|false-positive", "owner": "…", "reason": "…", "expires": "YYYY-MM-DD", "recorded": "<today>"}`
  It takes effect on the next finalize. Invalid entries are ignored and reported as warnings; expired ones reopen automatically. Remind the user that changes to decisions.json should go through code review by the system owner (CODEOWNERS).
