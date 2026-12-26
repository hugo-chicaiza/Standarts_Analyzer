# ExternalLibraries — licensed standard packs

Requirement libraries whose text the kit cannot redistribute (PCI SSC standards) or that only matter in one context
(a jurisdiction, a sector). The kit ships only the engine (`scripts/standards.py`) and this README; **the content of
this folder is git-ignored and never distributed**. Each user installs their own licensed copies.

A pack is inert until a project creates a profile for it (`standards.py skeleton <pack> --gates ...`). Projects
without a profile are not affected.

## Pack layout

```
ExternalLibraries/<pack-id>/          pack-id: lowercase letters, digits, '-'  (e.g. pci-sss)
  pack.json                           id, name, version, owner, license, gates
  *.md                                requirement files (README.md / CLAUDE.md are ignored)
  crosswalk.json                      optional: reviewed equivalences with ASVS or another pack (sealed too)
  MANIFEST.sha256                     written by `standards.py seal <pack>` after human review
```

`pack.json`:
```json
{"id": "pci-sss", "name": "PCI Secure Software Standard", "version": "v2.0 (January 2026)",
 "owner": "PCI SSC", "license": "internal use; do not redistribute",
 "gates": {"all": "always", "public": "Module C — interface reachable from public networks"}}
```
`gates` must include `all`. A gate is an applicability question asked once per project; requirements of gates not
selected are `not_applicable` in the profile automatically.

## Requirement format

```
---
software_type_gate: public            optional; the file's gate (else software-type=[...] below, else "all")
co_id: C3                             optional; group id (else the 2nd token of the file name)
co_title: Session Management          optional
---
### [SSS] C3-1.1                      one block per requirement: ### [TAG] <id>   (ids unique in the pack)
- Requirement: <verbatim text>        or a ```text fenced block on the following lines
- Source: <document, page>
Derived:
- Applicability-attributes: software-type=[public]; ...
- Verifiable-in-code: yes|partial|no  (missing = no → always manual evidence)
- Evidence if not code-verifiable: <what a human must provide>
- What to look for in code: <hint for the verifier>
- Cross-standard: [...]   - Applies-if: ...      (optional)
```

`Cross-standard` is a free-text hint from the source and is never used to infer anything. Equivalences that the engine
may act on go in `crosswalk.json`.

## Crosswalk (overlap with other standards)

```json
{"maps": [
  {"id": "SO08-1.1", "target": "asvs",     "target_id": "11.3.1", "rel": "equal",    "rationale": "same obligation"},
  {"id": "C3-1.1",   "target": "asvs",     "target_id": "7.2.1",  "rel": "superset", "rationale": "SSS also covers …"},
  {"id": "1-1",      "target": "pci-sslc", "target_id": "4-1",    "rel": "intersect"}
]}
```
- `rel` is the relation of **this pack's** requirement to the target, with CISO Assistant's semantics: `equal` (same
  obligation) · `subset` (contained in the target) · `superset` (broader than the target) · `intersect` (overlap only).
- What the engine does with it:
  - It hands `equal` verdicts and evidence to the verifier to confirm.
  - It infers verdicts only in the safe directions: target PASS → PASS when `equal`/`subset`, and target FAIL → FAIL
    when `equal`/`superset`. It never chains inferences and never touches manual-evidence rows. On a conflict, FAIL
    wins and the conflict is reported.
  - It derives finding tags from ASVS ones (`equal`/`superset`).
- `standards.py crosswalk <pack>` validates the file and lists the `Cross-standard` hints that are not mapped yet.
  `seal` refuses a crosswalk with errors, and editing it afterwards breaks integrity until a human re-seals.
- `standards.py ciso-library <pack>` turns the sealed pack (and its crosswalk) into CISO Assistant libraries under
  `<pack>/ciso/`: the framework and a mapping to ASVS 5.0.0 in both directions.
- A wrong map produces false compliance: review every `equal` and `subset` with the requirement texts side by side.
  When unsure, use `intersect`.

## Installing or updating a pack

1. Copy the files into `ExternalLibraries/<pack-id>/` and write `pack.json`.
2. Review them (they become the source of truth for every profile and verdict).
3. `python scripts/standards.py seal <pack-id>` — records hashes; any later edit fails the integrity check.
4. `python scripts/standards.py library <pack-id>` — counts per gate and per code-verifiability.

Updating a sealed pack changes its manifest; existing project profiles then warn that the pack changed.

## Packs in use (reference)

| Pack | Content | Gates |
|---|---|---|
| `pci-sss` | PCI Secure Software Standard v2.0 — Core + Modules A–D | all · account-data · poi · public · sdk |
| `pci-sslc` | PCI Secure Software Lifecycle Standard v2.0 | vendor-sslc |

Process-only regulation (COMF, SEPS, LOPDP, PCI DSS operational requirements) belongs in a GRC tool, not here:
only requirements with a code footprint gain anything from a pack.
