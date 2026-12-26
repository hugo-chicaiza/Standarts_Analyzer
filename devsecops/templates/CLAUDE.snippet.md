<!-- Optional: paste into a project's CLAUDE.md for always-on secure-coding guardrails (~150 tokens). -->
## Security (DevSecOps kit)
- Project security context: @.devsecops/PROJECT_CONTEXT.md
- Never invent business rules (limits, roles, approvals, balances) — ask, or add to Open questions.
- Enforce authorization server-side on every protected operation, including object ownership of client-supplied IDs.
- Parameterize all queries; no secrets in code, logs, tests, or client bundles; synthetic test data only.
- Changes touching authn/authz, money/value, sensitive data, or audit: add a negative test and run `/devsecops:review changes` before finishing.
- Don't weaken validation, constraints, tests, or logging to make a build pass.
