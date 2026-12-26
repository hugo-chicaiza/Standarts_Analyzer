# OWASP ASVS 5.0.0 requirement library

This directory is a reference library, not a codebase. Use it to determine which ASVS requirements apply to a target application and to assess them.

## Files

- `index.md` — levels explained, line format, chapter table, section map with counts.
- `applicability.md` — triage map: application characteristics → ASVS sections. Not ASVS text.
- `vNN-*.md` — one file per chapter. Each requirement is one line: `- **<id>** [L<min level>] <text>`.

## Workflow for "which requirements apply to app X"

1. **Profile the app.** From its code, docs or the user's description, list the characteristics in `applicability.md` (browser UI, API, uploads, own login, OAuth role, JWT, WebSocket, GraphQL, WebRTC, language, etc.). If something decisive is unknown, ask rather than guess.
2. **Fix the target level.** Use the level the user gives. If none, propose one (L2 is what ASVS says most apps should aim for) and say so; do not decide silently.
3. **Select sections** with `applicability.md`, then open only the chapter files you need.
4. **Filter by level.** Target L1 = `[L1]`; L2 = `[L1]`+`[L2]`; L3 = all. `grep -E '^\- \*\*[0-9.]+\*\* \[L[12]\]' vNN-*.md` lists L1+L2 lines.
5. **Judge each requirement** in the selected sections: Applicable / Not applicable (with a one-line reason) / Needs info. Read section notes — some narrow the scope (e.g. V17.2 excludes peer-to-peer).
6. **Report** as a table: `id | level | status | reason / evidence (file:line when assessing code)`, grouped by chapter, with totals per status.

## Rules

- Cite requirement IDs exactly (`5.2.3`, not `V5.2.3` in tables; chapter/section names use the `V` prefix).
- Quote requirement text from the chapter files; do not paraphrase from memory.
- Requirement text is CC BY-SA 4.0 (OWASP). Do not edit chapter files.
