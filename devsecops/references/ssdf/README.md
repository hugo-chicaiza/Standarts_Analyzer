# DevSecOps AI Kit

```
agent/devsecops_reviewer.md   system prompt: role, anti-hallucination rules, workflow, output contract
rules/ssdf-1.1.yaml           catalog derived only from NIST SP 800-218 Table 1 (plus your supply-chain notes, tagged SSC-NOTES)
schema/report.schema.json     required output format of the AI
schema/rule.schema.json       required shape of each catalog rule
tools/validate.py             validates catalogs and AI reports
```

## Notes
- `derivation: direct` = the SSDF example names it; `inferred` = my GitHub-specific implementation of an example (review or remove these if you want SSDF text only).
- Thresholds (SLAs, review periods) are `null` until you define them; the AI returns `NOT_VERIFIABLE` instead of guessing.
- GitHub API paths in `inputs` are unverified hints. Severities are tool-defined defaults, not NIST values.
- Other frameworks are not included.
