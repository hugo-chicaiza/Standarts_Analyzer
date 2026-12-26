---
name: threat-model
description: Threat-model a feature, workflow, or the whole system (STRIDE per trust boundary, abuse cases, mapped to existing controls in code) and produce security requirements and test cases. Use for new features or design changes before or during implementation.
argument-hint: "<feature | workflow | system>"
---

Threat model: $ARGUMENTS

Load `devsecops:core` rules if not in context (they include PROJECT_CONTEXT and its domain profile — use the profile's adversaries and abuse cases as the threat starting point). Read `.devsecops/out/inventory.md` if present.

1. **Model.** Actors, assets (with classification), entry points, trust boundaries, data flows for the target. Include a compact Mermaid `flowchart` of the data flow with trust boundaries as subgraphs.
2. **Threats.** For each boundary crossing and each critical step, apply STRIDE plus business abuse (fraud, workflow bypass, duplicate effects, insider misuse). Skip categories that genuinely don't apply. Max ~20 threats; merge similar ones.
3. **Map to controls.** For each threat, the existing control with `file:line` evidence **if implemented** (`verified`), documented-only (`target`), or `missing`. Never mark a control as present without seeing it.
4. **Rate** residual risk with the core severity rubric.
5. **Derive** security requirements (testable statements) and negative test cases for each missing/weak control.

Write `.devsecops/out/threat-model-<slug>.md`:
- Scope & assumptions · Diagram · Assets & actors · Threat table (ID, STRIDE/abuse, scenario, control + evidence, status, residual severity) · Security requirements · Test cases · Open questions.

Keep it under ~250 lines. Reply with the top 5 threats by residual risk and the file path. Missing controls on implemented code can be turned into findings with `/devsecops:review`.
