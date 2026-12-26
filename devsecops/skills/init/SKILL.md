---
name: init
description: Set up the DevSecOps kit in the current project — create .devsecops/, detect the stack, choose the domain profile, and draft PROJECT_CONTEXT.md from the real repository for a human to confirm.
disable-model-invocation: true
argument-hint: "[owner context file .md] [project name]"
---

Set up the DevSecOps kit for this project. Arguments: "$ARGUMENTS" — optionally the path of an **owner context document** (a `.md`/`.txt` describing purpose, users, roles, scope, architecture, plans) and/or a project name (default: the folder name).

**Two sources of truth, kept distinct.** The code shows what *exists*; the owner document states the *intent* — including what is planned, not built yet, or where the code has drifted from the design. Both matter: the intent defines what must be protected and which ASVS requirements apply; the code shows what is actually protected. Never let one silently overwrite the other.
- If an owner document is given (or one already exists at `.devsecops/context/owner-context.md`), copy it **verbatim** to `.devsecops/context/owner-context.md` (keep the original; never edit it) and treat its statements as `[owner-provided]`.
- If none is given, ask once whether the owner has one; if not, derive everything from the repository and say so.

1. If `.devsecops/PROJECT_CONTEXT.md` already exists, stop and ask whether to refresh it (keep human-written content; only update `[verified]` facts and the drift list) or leave it.
2. Create `.devsecops/` and copy from `${CLAUDE_PLUGIN_ROOT}/templates/`: `PROJECT_CONTEXT.md`, `config.json` (set `"project"`), `decisions.json`.
3. Run `python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" .` (use `python3` if `python` is unavailable). Read only `.devsecops/out/scan-summary.json`.
4. Explore efficiently (Glob for manifests, routes, models, Dockerfiles, CI files; Grep for auth/route decorators; read READMEs/docs). Do not read secret files.
5. **Ask the owner** with AskUserQuestion (max 4 questions, one call), since these change every severity judgment:
   - Domain profile(s) — options from `${CLAUDE_PLUGIN_ROOT}/references/domains/` (fintech, defense-aerospace, health, media-streaming, saas-multitenant, ics-iot, ecommerce), multi-select; suggest the one the code indicates.
   - Exposure (internet / partner / internal / air-gapped).
   - Most sensitive data and the worst realistic outcome (money, safety/mission, privacy, availability).
   - Whether source code may be sent to the AI model provider, and under which hosting/classification constraints.
   If the answer to the last one is "no", stop after writing the context and explain the kit's LLM steps cannot run; only the deterministic scanners (scan.py) can.
6. Read the chosen domain profile(s), then fill `.devsecops/PROJECT_CONTEXT.md` from **both** sources:
   - Owner intent → tag `[owner-provided]` (cite the section of `context/owner-context.md`). Planned features → `[target]`.
   - Facts confirmed in code → `[verified <today>]` with paths. When the owner states something the code confirms, keep both tags.
   - **Drift** (add a `## 13. Intent vs implementation` section): one line per mismatch — documented but not found in code (`NOT FOUND`), implemented differently (`DIFFERS: …`), or present in code but absent from the intent (`UNDOCUMENTED`). Drift is valuable security input: reviewers treat `[target]` controls as missing until verified, and `UNDOCUMENTED` endpoints as attack surface to review.
   - Facts verified in the repo → `[verified <today>]` with paths. Owner answers → `[owner-confirmed <today>]`.
   - §8: list which profile invariants apply to this system, mapped to the code that implements them (or `NOT FOUND`).
   - Business facts you cannot see (classification, regulations, approval rules, limits) → leave placeholders and add them to §12 Open questions, using the profile's §7 questions.
   - Stay under 250 lines; remove template comments in sections you fully filled.
7. Recommend (don't apply without asking):
   - ignore `.devsecops/out/` in VCS; keep `PROJECT_CONTEXT.md`, `config.json`, `decisions.json`, `history/`;
   - copy `${CLAUDE_PLUGIN_ROOT}/templates/settings.json` → `.claude/settings.json` (permission deny rules) and `${CLAUDE_PLUGIN_ROOT}/templates/CODEOWNERS` entries so changes to `.devsecops/` need owner review.
8. **ASVS profile.** Offer to generate the project's OWASP ASVS 5.0.0 requirement profile now with the `devsecops:asvs-profile` skill (target level from the owner; L2 is ASVS's recommendation for most apps), or to import an existing hand-made profile. Once approved, every assessment verifies the project against it.
   If the context confirms a standard that has an installed pack (`python "${CLAUDE_PLUGIN_ROOT}/scripts/standards.py" packs`, e.g. PCI SSS for payment software), offer its profile too with the `devsecops:standards-profile` skill. Never create one the owner has not confirmed.
9. Report: domain profile chosen, ASVS and pack profile status, scanners installed/missing (install hints from scan-summary), what still needs owner input, next step `/devsecops:assess`.
