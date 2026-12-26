---
name: standards-profile
description: Generate, review or approve the project's profile for an external standard pack (PCI SSS, PCI Secure SLC or another pack in ExternalLibraries/), or export its manual-evidence items for a GRC tool. Use when the user asks which PCI SSS/SLC requirements apply or wants a profile for an installed pack.
argument-hint: "[generate <pack> | validate <pack> | approve <pack> | export <pack> [--grc ciso] | crosswalk <pack> | ciso-library <pack> | packs]"
---

Request: "$ARGUMENTS" (if empty, `packs`).

Packs are licensed requirement libraries in `${CLAUDE_PLUGIN_ROOT}/ExternalLibraries/<pack>/` (read its `README.md` first). They are not part of the kit and are opt-in per project. **Quote requirement text only from the pack files or from `standards.py list` — never from memory, never an id you have not seen there.** Never edit pack files.

Run kit scripts with the **Bash** tool exactly as written, one per call, no `cd`, no PowerShell: `python "${CLAUDE_PLUGIN_ROOT}/scripts/standards.py" <command> <pack> .` Inspect files with Read/Glob/Grep. If a script call is denied, stop and tell the user.

## packs
`standards.py packs` — list installed packs and integrity. A pack with an integrity error must not be used: tell the user a human has to review and re-seal it.

## generate <pack>
1. **Gates.** Run `standards.py skeleton <pack> .` without `--gates`: it prints each gate's question. Answer each from `.devsecops/PROJECT_CONTEXT.md` and the code (e.g. PCI SSS `public`: Grep for HTTP routers; `account-data`: Grep for PAN/card fields, tokenization). Ask the user (AskUserQuestion) for any gate you cannot confirm; never select or drop a gate silently. Then run `standards.py skeleton <pack> . --gates <g1,g2>` (ask before `--force` if a profile exists).
2. **Judge every needs_info row** in `.devsecops/requirements/<pack>-profile.md` (edit status/owner/reason cells only), reading each requirement with `standards.py list <pack> --ids ...`:
   - `applicable` — owner `BE` when the repository implements it (only rows with code `yes`/`partial` are verified in code), `Doc`/`Infra`/vendor otherwise. Reason: where/why.
   - `delegated` (provider executes it), `conditional` (reason states the condition), `not_applicable` (verified absent and not planned), `needs_info` (question).
   When in doubt, include. Rows of unselected gates are already `not_applicable`; leave them.
3. **Validate** with `standards.py validate <pack> .` until `VALID`.
4. **Report**: gates, totals per status, rows verified in code vs manual evidence, open questions. Ask the user to review and approve.

## validate <pack>
Run validate; summarize errors and warnings (pack changed, PROJECT_CONTEXT changed, not approved).

## approve <pack>
Human decision: show totals and open items, ask who approves (name/role), then `standards.py approve <pack> . --by "<name/role>"`. From then on, `pipeline.py` verifies the profile in every run.

## export <pack>
After a pipeline run, `standards.py export <pack> .` writes `.devsecops/out/std-<pack>-evidence.csv`: every requirement that needs evidence outside the repo, with the evidence the standard expects — the input for the GRC tool. With `--grc ciso` it writes `.devsecops/out/std-<pack>-ciso.csv` instead: every requirement's result as a CISO Assistant audit import (Data wizard → Compliance assessment); `asvs.py export . --grc ciso` does the same for ASVS. Tell the user where it is.

## crosswalk <pack>
`standards.py crosswalk <pack>` — validates the pack's `crosswalk.json` (equivalences with ASVS or another pack) and lists `Cross-standard` hints not mapped yet. Report the counts and errors. The crosswalk lives inside the pack: you never edit it. If the user wants maps added, propose them (id, target, target_id, rel, rationale, quoting both texts) for a human to add and re-seal; when unsure, propose `intersect`.

## ciso-library <pack>
`standards.py ciso-library <pack>` writes `ExternalLibraries/<pack>/ciso/<pack>.yaml` (framework; gates become implementation groups) and, with a crosswalk, `mapping-<pack>-and-asvs-5.0.0.yaml`. Tell the user to load, in CISO Assistant → Catalog → Libraries: OWASP ASVS 5.0.0 (built in), then the framework, then the mapping. When regenerating after a pack/crosswalk change, pass `--version N` higher than the loaded one.
