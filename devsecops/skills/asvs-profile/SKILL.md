---
name: asvs-profile
description: Generate, import, review or approve the project's OWASP ASVS 5.0.0 requirement profile — which requirements apply at the target level given this project's context. Use when the user asks which ASVS requirements apply, wants an ASVS profile, or changes the project context.
argument-hint: "[generate | import <file.md> | validate | approve]"
---

ASVS profile request: "$ARGUMENTS" (if empty, `generate`).

The requirement library is the verbatim OWASP ASVS 5.0.0 text in `${CLAUDE_PLUGIN_ROOT}/references/asvs/5.0.0/` (CC BY-SA 4.0; never edit it). Read its `CLAUDE.md`, `index.md` and `applicability.md` first. **Quote requirement text only from the chapter files or from `asvs.py list` — never from memory, and never cite an id you have not seen there.**

Run kit scripts with the **Bash** tool exactly as written, one per call, no `cd`, no PowerShell: `python "${CLAUDE_PLUGIN_ROOT}/scripts/asvs.py" <command> .` Inspect files with Read/Glob/Grep, never with shell commands (`ls`, `cat`…): those may be denied. A denial of some other command does **not** mean the kit scripts are blocked — always try the script call itself, and stop only if *that* call is denied.

## generate (the workflow of the library's CLAUDE.md, made reproducible)

1. **Profile the app.** Read `.devsecops/PROJECT_CONTEXT.md`, `.devsecops/out/scan-summary.json` (run `scan.py` first if missing) and, if present, `.devsecops/out/inventory.md`. For every row of `applicability.md` decide whether the characteristic is present: browser UI, cookies, third-party scripts, HTTP API, GraphQL, WebSockets, uploads, archives, downloads, file paths from input, own login vs delegated IdP, MFA, sessions, admin/multi-tenant, JWT, OAuth client/resource server/authorization server, OIDC RP/OP, public-key crypto, service-to-service links, memory-unsafe code, concurrency on shared state, anti-automation needs, WebRTC. **Verify in code** when the repository can show it (Grep for e.g. `UploadFile`, `WebSocket`, `graphql`, `jwt`, `set_cookie`, `subprocess`). If something decisive is unknown, ask the user (AskUserQuestion, max 4 questions in one call); in a non-interactive run, record it as `needs_info` instead of guessing.
2. **Fix the target level.** Use the level in PROJECT_CONTEXT §11 or the one the user gives. If none, propose one (L2 is what ASVS says most applications should aim for), say so, and ask — never decide silently.
3. **Skeleton.** `python "${CLAUDE_PLUGIN_ROOT}/scripts/asvs.py" skeleton . --level L<n>` writes `.devsecops/requirements/asvs-profile.md` with **every** requirement at that level as `needs_info` (completeness is guaranteed by the script). If a profile already exists, ask before using `--force`.
4. **Select sections** with `applicability.md` (always-applicable + activated by the characteristics found), then open only the chapter files you need, and read each section's scope text and notes — some narrow the scope.
5. **Judge every row** in `.devsecops/requirements/asvs-profile.md` (edit the table cells only):
   - `applicable` — the requirement is enforceable for this architecture (not "already met"). Reason: *why it applies / where* (module, endpoint, component). Owner: who implements and evidences it — `BE` (backend in this repo), `FE`, `Infra`, `Doc`, or the provider name.
   - `delegated` — an external provider executes it (IdP such as WorkOS, WAF/CDN); the team configures it and keeps evidence. Owner = provider.
   - `conditional` — applies only if a still-open design decision is confirmed; the reason states the condition ("applies if reports are downloadable as files").
   - `not_applicable` — the technology/feature does not exist; one-line reason ("no WebSockets in v1").
   - `needs_info` — a question for the owner.
   Use the PROJECT_CONTEXT domain profile to sharpen the "where" (e.g. fintech: balances, approvals, card crypto).
   **When in doubt, include** (the library's rule): mark `not_applicable` only when the feature's absence is verified in code *and* not planned in PROJECT_CONTEXT; otherwise use `applicable` or `conditional`. Apply requirements **by analogy** when the architecture has the same risk under another name — e.g. branch/agency/region/business-unit data partitions are tenants for 8.4.1; a planned integration counts even if not coded yet (→ `conditional`). Write "by analogy: …" in the reason.
6. **Validate.** `python "${CLAUDE_PLUGIN_ROOT}/scripts/asvs.py" validate .` — fix every ERROR (unknown id, wrong level, missing requirement, missing reason/owner) and rerun until `VALID`.
7. **Report** to the user: target level, totals per status, applicable by owner, the top-10 priorities for this project (ids + one line why, using the domain profile), every `conditional` and `needs_info` as a question. Ask them to review the file and, when satisfied, approve it.

## import <file.md>
Convert a hand-made profile (tables under headings Aplica / Delegados / Condicionales / No aplican): `python "${CLAUDE_PLUGIN_ROOT}/scripts/asvs.py" import <file.md> . --level L<n>`, then run validate and report unknown ids, level mismatches and gaps the import found.

## validate
Run validate and summarize errors and warnings (including "PROJECT_CONTEXT changed since this profile was generated").

## approve
Approval is a human decision. Show the totals and the open items, ask who approves (name/role), then run `python "${CLAUDE_PLUGIN_ROOT}/scripts/asvs.py" approve . --by "<name/role>"`. Once approved, every assessment verifies the project against this fixed list (requirements owned by `BE` are checked in code; the rest are listed as manual evidence).
