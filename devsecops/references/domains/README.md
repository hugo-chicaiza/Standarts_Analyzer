# Domain profiles

A domain profile tells reviewers what "critical" means in a field: who attacks it, what must never happen, which
abuse cases scanners miss, and how to calibrate severity. PROJECT_CONTEXT.md declares one or more profiles
(`Domain profile(s): fintech, saas-multitenant`); reviewers read only those files.

Every profile has the same sections so agents can use them mechanically:
1. Adversaries & motivation · 2. Crown jewels · 3. Invariants that must hold · 4. Priority abuse cases
5. Severity calibration · 6. Standards to consider (only if applicability is confirmed) · 7. Questions for the owner

Profiles are generic to a field. Anything specific to one system belongs in that project's PROJECT_CONTEXT.md.
To add a profile, copy an existing one, keep it under ~80 lines, and prefer concrete, testable statements.

Available: fintech · defense-aerospace · health · media-streaming · saas-multitenant · ics-iot · ecommerce
