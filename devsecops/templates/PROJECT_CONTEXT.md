# PROJECT_CONTEXT

<!--
This file is how the kit understands WHAT it is protecting. A SQL injection in a bank, a satellite ground station
and a streaming app are three different risks; this file is what makes the reviewers judge them differently.

Layering:
  - Domain profile(s) (kit: references/domains/*.md) = generic knowledge of the field (adversaries, invariants,
    abuse cases, severity calibration, standards). Declare them in §1; don't repeat their content here.
  - This file = facts specific to THIS system, plus deviations from the profile.

Rules: 80–250 lines. Every line should change how a reviewer judges risk.
Tag facts: [verified YYYY-MM-DD] seen in code/env · [owner-provided] from .devsecops/context/owner-context.md · [owner-confirmed YYYY-MM-DD] answered by the owner · [target] planned · [assumed].
Changes to this file should be reviewed by the system owner (it directly lowers or raises severities).
-->

Last reviewed: YYYY-MM-DD by <role>

## 1. Identity and domain
- **Project:** <name> — <one-line purpose>
- **Domain profile(s):** <fintech | defense-aerospace | health | media-streaming | saas-multitenant | ics-iot | ecommerce | none>
- **Regulated context / jurisdictions:** <e.g. banking regulator X, GDPR, HIPAA, ITAR — only if confirmed>
- **Exposure:** <internet-facing | partner network | internal network | air-gapped>; users: <customers | staff | devices>
- **Criticality:** <what happens to people, money, mission or trust if this fails or is breached>
- **AI review constraints:** <may source code be sent to the model provider? data classification limits? approved hosting>

## 2. Adversary model
<!-- Start from the domain profile; list who is MOST relevant here and anything the profile misses. -->
- Primary adversaries: <e.g. external fraudsters, malicious insiders (tellers), nation-state>
- Assumed attacker starting points: <anonymous internet user | authenticated customer | employee | compromised dependency>
- Out of scope threats (with owner sign-off): <e.g. physical attacks on data center>

## 3. Stack and layout
| Layer | Technology / version | Path |
|---|---|---|
| Backend | | |
| Frontend | | |
| Data stores | | |
| AuthN / IdP | | |
| Infra / deploy | | |
| CI/CD | | |

## 4. Commands
<!-- Exact commands. Agents run only these; they never guess. -->
- Install: ``
- Unit tests: ``
- Integration tests: ``
- Lint / type check: ``

## 5. Crown jewels and data classification
| Asset / data | Classification | Where stored | Notes |
|---|---|---|---|
| | restricted / confidential / internal / public | | |

## 6. Actors, roles, trust boundaries
- Roles → permissions: <role: what it may do>
- Trust boundaries: <browser→API, API→DB, service→third party, CI→cloud>
- Segregation of duties / approvals: <which actions require a second person>

## 7. Critical workflows
| Workflow | Actor | Entry point | Must never happen |
|---|---|---|---|
| | | | |

## 8. Business invariants (project-specific)
<!-- Confirm which profile invariants apply, and add system-specific ones. Reviewers test code against these. -->
- INV-1:
- Profile invariants that do NOT apply here (and why):

## 9. Severity calibration overrides
<!-- Only where this system differs from the domain profile, e.g. "internal-only admin tool: cap exposure-based severity at high". -->
-

## 10. Integrations
| System | Direction | Auth method | Data exchanged |
|---|---|---|---|

## 11. Security requirements, accepted risks, constraints
- Applicable standards (only if confirmed) and target level: <e.g. OWASP ASVS 5.0 L2, PCI DSS v4.0.1>
- Known accepted risks (owner, expiry): record them in `.devsecops/decisions.json`, not here.
- Environment limitations: <e.g. DB not reachable locally>

## 12. Open questions
<!-- Unresolved business/security decisions. Reviewers add here; never invent answers. -->
- [ ] <question> — owner: <role>

## 13. Intent vs implementation (drift)
<!-- Filled by /devsecops:init when an owner context document exists. One line per mismatch. -->
- NOT FOUND: <documented capability/control with no implementation in code>
- DIFFERS: <implemented differently from the stated design>
- UNDOCUMENTED: <endpoint/module present in code but absent from the owner's intent>
