# Maintaining the DevSecOps kit

This folder is a local plugin marketplace; the plugin is `devsecops/` (see its README). This file only loads when
you work on the kit itself — it is never shipped to projects. `_archive/` holds the pre-kit originals (safe to delete). Sibling folder `../CISO_Assistant/` is the GRC tool for
process controls (not part of the kit). Licensed packs live in `devsecops/ExternalLibraries/` (git-ignored, never shipped).

- Always-loaded text stays minimal: skill/agent `description` fields are in context every session; bodies load on use.
- Trust logic lives in deterministic stdlib-only scripts (`devsecops/scripts/`), never in prompts alone.
- Agents exchange data through files in `.devsecops/out/`; review agents have no shell and write only their own file.
- Field knowledge goes in `devsecops/references/domains/<profile>.md`; nothing project-specific goes in the kit.
- After any change: `claude plugin validate ./devsecops` and `python -m unittest discover -s tests` (must be green).
  Add a test for every bug or attack you fix.
- Documentation is part of every change: `USER_GUIDE.md` (commands/processes), `docs/QUE_HACE.md` (architecture),
  `docs/CONTROLES_DE_SEGURIDAD.md` (every check per component), `docs/CONFIGURACION.md` (every config key). A new
  script, flag, check or config key is not done until it is documented there.
