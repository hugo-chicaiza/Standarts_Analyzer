#!/usr/bin/env python3
"""External standard packs (PCI SSS, PCI Secure SLC, regulations...): per-project profiles and code verification (stdlib only).

Packs live in ExternalLibraries/<pack>/ (pack.json + requirement .md files + MANIFEST.sha256). Their text is licensed by
its owner and is NOT distributed with the kit (see ExternalLibraries/README.md). Same trust model as asvs.py: the
scripts do every mechanical step, the LLM only judges, humans approve.

  python standards.py packs                                   list installed packs and their integrity
  python standards.py seal <pack>                             (human) write MANIFEST.sha256 after installing/updating a pack
  python standards.py library <pack>                          verify integrity, print counts per gate / code-verifiability
  python standards.py list <pack> [--ids a,b] [--gate g] [--json]   exact requirement text for agents
  python standards.py skeleton <pack> [project] --gates g1,g2 every requirement in the profile; gates not selected -> not_applicable
  python standards.py validate <pack> [project]               ids exist, gates consistent, complete, reasons, stale, approval
  python standards.py approve <pack> [project] --by "<name>"  record human approval
  python standards.py plan <pack> [project]                   split: what agents verify in code vs manual evidence
  python standards.py score <pack> [project]                  validate agent verdicts mechanically -> .devsecops/out/std-<pack>.json
  python standards.py export <pack> [project] [--grc ciso]    manual-evidence rows as CSV (input for a GRC tool); with
                                                              --grc ciso, every row as a CISO Assistant audit import
  python standards.py crosswalk <pack>                        validate the pack's crosswalk.json and list Cross-standard
                                                              hints not mapped yet
  python standards.py ciso-library <pack> [--out dir] [--version N]   CISO Assistant libraries from the sealed pack: the
                                                              framework and (with a crosswalk) the mapping to ASVS 5.0.0

Crosswalk (optional, ExternalLibraries/<pack>/crosswalk.json, sealed with the pack): human-reviewed equivalences between
this pack's requirements and ASVS or another pack. `rel` is the relation of THIS pack's requirement to the target, with
CISO Assistant's semantics (equal · subset: contained in the target · superset: broader than the target · intersect).
Only the logically safe directions are inferred: a target PASS implies PASS when rel is equal/subset; a target FAIL
implies FAIL when rel is equal/superset; intersect implies nothing. A verdict inferred this way never feeds another
inference (no chains).
"""
import argparse
import csv
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIBS = HERE.parent / "ExternalLibraries"
sys.path.insert(0, str(HERE))

PACK_RX = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
BLOCK = re.compile(r"^### \[([^\]]+)\]\s*(.+?)\s*$")
FIELD = re.compile(r"^- ([A-Za-z][A-Za-z /-]*?):\s*(.*)$")
STATUSES = ["applicable", "delegated", "conditional", "not_applicable", "needs_info"]
VERDICTS = ["PASS", "FAIL", "NOT_VERIFIABLE", "NOT_APPLICABLE", "MANUAL_REVIEW"]
CODE_OWNERS = {"BE", "BACKEND", "API", "APP", "CODE"}
CODE_LEVELS = ("yes", "partial", "no")
XWALK = "crosswalk.json"
RELS = ("equal", "subset", "superset", "intersect")
TAG_ID = re.compile(r"^[\w .:/()-]{1,60}$")
CISO = {"PASS": ("compliant", "done"), "FAIL": ("non_compliant", "done"), "NOT_APPLICABLE": ("not_applicable", "done"),
        "MANUAL_REVIEW": ("not_assessed", "to_do"), "NOT_VERIFIABLE": ("not_assessed", "to_do")}


def die(msg):
    sys.exit(f"standards: {msg}")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ---------------------------------------------------------------- packs
def pack_dir(pack: str) -> Path:
    if not PACK_RX.match(pack or ""):
        die(f"invalid pack id '{pack}' (lowercase letters, digits, '-')")
    d = LIBS / pack
    if not (d / "pack.json").is_file():
        die(f"pack '{pack}' not installed: {d.as_posix()}/pack.json missing (see ExternalLibraries/README.md)")
    return d


def pack_meta(pack: str) -> dict:
    try:
        m = json.loads((pack_dir(pack) / "pack.json").read_text(encoding="utf-8"))
    except ValueError as e:
        die(f"{pack}/pack.json is not valid JSON ({e})")
    if not isinstance(m, dict) or not isinstance(m.get("gates"), dict) or "all" not in m["gates"]:
        die(f"{pack}/pack.json needs a 'gates' object that includes 'all'")
    m.setdefault("name", pack)
    return m


def content_files(d: Path) -> list:
    return sorted(p for p in d.glob("*.md") if p.name.upper() not in ("README.MD", "CLAUDE.MD"))


def sealed_files(d: Path) -> list:
    """Every file the manifest must cover: requirement files, pack.json and the optional crosswalk."""
    return content_files(d) + [d / "pack.json"] + ([d / XWALK] if (d / XWALK).exists() else [])


def integrity(pack: str) -> list:
    d = pack_dir(pack)
    man = d / "MANIFEST.sha256"
    if not man.exists():
        return ["MANIFEST.sha256 missing (a human must review the files, then run: standards.py seal " + pack + ")"]
    problems, listed = [], set()
    for line in man.read_text(encoding="utf-8").splitlines():
        h, _, name = line.partition("  ")
        if not name:
            continue
        listed.add(name)
        p = d / name
        if "/" in name or "\\" in name or not p.is_file():
            problems.append(f"missing {name}")
        elif sha(p) != h:
            problems.append(f"modified {name} (library files must not be edited; re-seal only after human review)")
    for p in sealed_files(d):
        if p.name not in listed:
            problems.append(f"unsealed file {p.name} (not in MANIFEST.sha256)")
    return problems


def manifest_hash(pack: str) -> str:
    man = pack_dir(pack) / "MANIFEST.sha256"
    return hashlib.sha256(man.read_bytes()).hexdigest()[:16] if man.exists() else "unsealed"


def require_intact(pack: str):
    probs = integrity(pack)
    if probs:
        die(f"pack '{pack}' integrity check failed: " + "; ".join(probs))


def frontmatter(text: str) -> dict:
    fm = {}
    if text.startswith("---"):
        end = text.find("\n---", 3)
        for line in text[3:end if end > 0 else 0].splitlines():
            k, sep, v = line.partition(":")
            if sep:
                fm[k.strip()] = v.strip().strip('"')
    return fm


def gate_of(fm: dict, attrs: str, gates: dict) -> str:
    g = fm.get("software_type_gate", "")
    if g in gates:
        return g
    m = re.search(r"software-type=\[([^\]]*)\]", attrs or "")
    if m:
        first = m.group(1).split(",")[0].strip()
        if first in gates:
            return first
    return "all"


def raw_blocks(pack: str) -> dict:
    """id -> its whole `### [TAG] id` block, verbatim (first occurrence wins, like load_pack)."""
    out = {}
    for f in content_files(pack_dir(pack)):
        cur, fence = None, False
        for line in f.read_text(encoding="utf-8").splitlines():
            if not fence:
                m = BLOCK.match(line)
                if m:
                    rid = m.group(2).strip().strip("[]").strip()
                    cur = None
                    if rid not in out:
                        cur = out[rid] = []
                elif re.match(r"^#{1,3}\s", line):
                    cur = None
            if line.strip().startswith("```"):
                fence = not fence
            if cur is not None:
                cur.append(line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


def load_pack(pack: str) -> dict:
    meta = pack_meta(pack)
    gates, reqs = meta["gates"], {}
    for f in content_files(pack_dir(pack)):
        text = f.read_text(encoding="utf-8")
        fm = frontmatter(text)
        stem_parts = f.stem.split("-")
        group = (fm.get("co_id") or (stem_parts[1] if len(stem_parts) > 1 else f.stem)).strip()
        cur, fence, key = None, False, None
        for line in text.splitlines():
            if fence:
                if line.strip().startswith("```"):
                    fence = False
                else:
                    cur["Requirement"] = (cur.get("Requirement", "") + " " + line.strip()).strip()
                continue
            m = BLOCK.match(line)
            if m:
                rid = m.group(2).strip().strip("[]").strip()
                cur = {"id": rid, "tag": m.group(1), "file": f.name, "group": group, "_fm": fm,
                       "group_title": fm.get("co_title", ""), "module": fm.get("module", "")}
                if rid in reqs:
                    reqs[rid]["_dup"] = True
                    continue
                reqs[rid] = cur
                continue
            if cur is None:
                continue
            if line.strip().startswith("```") and key == "Requirement":
                fence = True
                continue
            fm2 = FIELD.match(line)
            if fm2:
                key = fm2.group(1).strip()
                if key not in cur:  # first occurrence wins (nested lists repeat labels)
                    cur[key] = fm2.group(2).strip()
    out = {}
    for rid, r in reqs.items():
        code = (r.get("Verifiable-in-code") or "no").lower()
        out[rid] = {"id": rid, "text": r.get("Requirement", ""), "file": r["file"], "group": r["group"],
                    "group_title": r["group_title"], "module": r.get("Module") or r["module"],
                    "gate": gate_of(r["_fm"], r.get("Applicability-attributes", ""), gates),
                    "code": code if code in CODE_LEVELS else "no",
                    "evidence_if_not_code": r.get("Evidence if not code-verifiable", ""),
                    "look_for": r.get("What to look for in code", ""), "cross": r.get("Cross-standard", ""),
                    "applies_if": r.get("Applies-if", ""), "source": r.get("Source", ""), "dup": bool(r.get("_dup"))}
    return out


_ID_PARTS = re.compile(r"(\d+)|(\D+)")


def id_key(i: str):
    return tuple((0, int(a), "") if a else (1, 0, b) for a, b in _ID_PARTS.findall(i))


# ---------------------------------------------------------------- crosswalk
def asvs_ids() -> set:
    from asvs import load_library
    return set(load_library())


def installed(pack: str) -> bool:
    return bool(PACK_RX.match(pack or "")) and (LIBS / pack / "pack.json").is_file()


def load_crosswalk(pack: str) -> tuple:
    """(maps, errors) from ExternalLibraries/<pack>/crosswalk.json; no file -> ([], [])."""
    p = pack_dir(pack) / XWALK
    if not p.exists():
        return [], []
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as e:
        return [], [f"{XWALK} is not valid JSON ({e})"]
    raw = d.get("maps") if isinstance(d, dict) else None
    if not isinstance(raw, list):
        return [], [f"{XWALK} needs a 'maps' list"]
    lib, known, maps, errors, seen = load_pack(pack), {}, [], [], set()
    for n, m in enumerate(raw, 1):
        if not isinstance(m, dict):
            errors.append(f"map {n}: not an object")
            continue
        i, tgt, tid, rel = (str(m.get(k) or "").strip() for k in ("id", "target", "target_id", "rel"))
        bad = []
        if i not in lib:
            bad.append(f"'{i}' is not a requirement of {pack}")
        if rel not in RELS:
            bad.append(f"rel '{rel}' invalid ({'|'.join(RELS)})")
        if tgt == "asvs":
            tid = tid.lstrip("Vv")
            if "asvs" not in known:
                known["asvs"] = asvs_ids()
            if tid not in known["asvs"]:
                bad.append(f"'{tid}' is not an ASVS 5.0.0 requirement")
        elif tgt == pack or not PACK_RX.match(tgt):
            bad.append(f"target '{tgt}' invalid (asvs or another pack id)")
        elif installed(tgt):  # a pack that is not installed here keeps its maps inert; ids are checked when it is
            if tgt not in known:
                known[tgt] = set(load_pack(tgt))
            if tid not in known[tgt]:
                bad.append(f"'{tid}' is not a requirement of {tgt}")
        if (i, tgt, tid) in seen:
            bad.append("duplicated")
        seen.add((i, tgt, tid))
        if bad:
            errors.append(f"map {n} ({i} -> {tgt} {tid}): " + "; ".join(bad))
            continue
        maps.append({"id": i, "target": tgt, "target_id": tid, "rel": rel, "rationale": str(m.get("rationale") or "")[:300]})
    return maps, errors


def implied(rel: str, verdict: str):
    """What a target's verdict proves about this pack's requirement (rel = this requirement relative to the target)."""
    if verdict == "PASS" and rel in ("equal", "subset"):  # the target demands at least as much
        return "PASS"
    if verdict == "FAIL" and rel in ("equal", "superset"):  # this requirement demands at least what the target does
        return "FAIL"
    return None


def target_label(tgt: str) -> str:
    return "ASVS" if tgt == "asvs" else tgt


def target_results(root: Path, tgt: str) -> dict:
    """Direct verdicts of a target in this project's latest results (inferred verdicts are excluded: no chains)."""
    out = root / ".devsecops" / "out"
    try:
        d = json.loads((out / ("asvs.json" if tgt == "asvs" else f"std-{tgt}.json")).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    rows = d.get("requirements") if isinstance(d, dict) else None
    return {str(r.get("id")).lstrip("Vv") if tgt == "asvs" else str(r.get("id")): r for r in rows or []
            if isinstance(r, dict) and not str(r.get("source", "")).startswith("crosswalk")}


def project_packs(root: Path) -> list:
    """Installed packs this project opted into (it has a profile for them)."""
    if not LIBS.is_dir():
        return []
    return [d.name for d in sorted(LIBS.iterdir()) if d.is_dir() and installed(d.name)
            and (root / rel_profile(d.name)).exists()]


def tag_findings(root: Path, findings: list) -> list:
    """Set each finding's `standards` tags: explicit ids that exist in the pack, plus ids derived from its ASVS tags
    through the crosswalk (an ASVS violation is a violation of an equal or broader pack requirement). Requirements the
    profile marks not_applicable are not derived. Returns warnings."""
    warnings, packs = [], {}
    for pk in project_packs(root):
        probs = integrity(pk)
        if probs:
            warnings.append(f"pack {pk}: integrity check failed, its finding tags were skipped")
            continue
        lib = load_pack(pk)
        na = {r["id"] for r in read_profile(root / rel_profile(pk))["rows"] if r["status"] == "not_applicable"}
        by_asvs = {}
        for m in load_crosswalk(pk)[0]:
            if m["target"] == "asvs" and m["rel"] in ("equal", "superset") and m["id"] not in na:
                by_asvs.setdefault(m["target_id"], set()).add(m["id"])
        packs[pk] = (lib, by_asvs)
    for f in findings:
        tags = f.get("standards") if isinstance(f.get("standards"), dict) else {}
        new = {}
        for pk, (lib, by_asvs) in packs.items():
            ids = {i for i in tags.get(pk, []) if i in lib}
            ids |= {i for a in f.get("asvs", []) for i in by_asvs.get(a, ())}
            if ids:
                new[pk] = sorted(ids, key=id_key)
        if new:
            f["standards"] = new
        else:
            f.pop("standards", None)
    return warnings


# ---------------------------------------------------------------- profile io
def rel_profile(pack: str) -> Path:
    return Path(".devsecops") / "requirements" / f"{pack}-profile.md"


def ctx_hash(root: Path) -> str:
    p = root / ".devsecops" / "PROJECT_CONTEXT.md"
    return sha(p)[:16] if p.exists() else "absent"


def cell(v) -> str:
    return str(v or "").replace("|", "/").replace("\n", " ").strip()


def read_profile(p: Path) -> dict:
    meta, rows = {}, []
    for line in p.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^- \*\*(\w[\w_ ]*)\*\*:\s*(.*)$", line)
        if m and not rows:
            meta[m.group(1).strip().lower().replace(" ", "_")] = m.group(2).strip().strip("`")
            continue
        if line.startswith("|"):
            c = [x.strip() for x in line.strip().strip("|").split("|")]
            if len(c) >= 6 and c[0] not in ("id",) and not set(c[0]) <= set("-: "):
                rows.append({"id": c[0], "gate": c[1], "code": c[2], "status": c[3].lower(), "owner": c[4], "reason": c[5]})
    return {"meta": meta, "rows": rows}


def write_profile(p: Path, pack: str, root: Path, gates: list, rows: list, lib: dict, source: str):
    meta = pack_meta(pack)
    p.parent.mkdir(parents=True, exist_ok=True)
    by = {}
    for r in sorted(rows, key=lambda r: id_key(r["id"])):
        q = lib.get(r["id"], {})
        by.setdefault(f"{q.get('group', '?')} {q.get('group_title', '')}".strip(), []).append(r)
    L = [f"# {meta['name']} profile — {root.name}", "",
         "<!-- Generated and validated by the DevSecOps kit (scripts/standards.py). Edit status/owner/reason, then run",
         f"     `standards.py validate {pack}` and `standards.py approve {pack}`. Requirement text is NOT stored here: it is read",
         "     from the sealed pack in ExternalLibraries/, so it can never drift from the source. -->", "",
         f"- **pack**: {pack}",
         f"- **dictionary**: {meta['name']} {meta.get('version', '')} (manifest {manifest_hash(pack)})".replace("  ", " "),
         f"- **gates**: {', '.join(gates)}",
         f"- **project_context_sha256**: {ctx_hash(root)}",
         f"- **generated**: {dt.date.today().isoformat()} ({source})",
         "- **approved_by**: ", "- **approved_on**: ", "",
         "Gates: " + " · ".join(f"`{g}` {q}" for g, q in meta["gates"].items()), "",
         "Statuses: applicable · delegated (a provider executes it; the team keeps evidence) · conditional (reason states the",
         "condition) · not_applicable (reason required) · needs_info (question in reason). `code` = verifiable in code per the",
         "pack (yes/partial/no). Owner: BE (backend code) · FE · Infra · Doc · vendor. Only applicable/conditional rows owned",
         "by BE with code yes/partial are verified in code; every other row is listed as manual evidence.", ""]
    for grp, rs in by.items():
        L += [f"## {grp}", "", "| id | gate | code | status | owner | reason |", "|---|---|---|---|---|---|"]
        for r in rs:
            q = lib.get(r["id"], {})
            L.append(f"| {cell(r['id'])} | {q.get('gate', '?')} | {q.get('code', '?')} | {r['status']} | {cell(r.get('owner'))} "
                     f"| {cell(r.get('reason'))} |")
        L.append("")
    p.write_text("\n".join(L), encoding="utf-8")


# ---------------------------------------------------------------- commands
def cmd_packs():
    if not LIBS.is_dir():
        print("no ExternalLibraries/ directory")
        return
    found = False
    for d in sorted(x for x in LIBS.iterdir() if x.is_dir()):
        if not (d / "pack.json").is_file():
            continue
        found = True
        probs = integrity(d.name)
        print(f"{d.name}: {pack_meta(d.name)['name']} · {len(load_pack(d.name))} requirements · "
              + ("intact" if not probs else f"INTEGRITY: {'; '.join(probs[:3])}"))
    if not found:
        print("no packs installed (see ExternalLibraries/README.md)")


def cmd_seal(pack: str):
    d = pack_dir(pack)
    files = sealed_files(d)
    lib = load_pack(pack)
    dups = sorted(i for i, r in lib.items() if r["dup"])
    if dups:
        die(f"duplicated requirement ids in pack: {', '.join(dups[:10])}")
    if not lib:
        die("no requirements found (expected '### [TAG] <id>' blocks)")
    _, xerr = load_crosswalk(pack)
    if xerr:
        die(f"{XWALK} has errors (fix them before sealing): " + "; ".join(xerr[:10]))
    (d / "MANIFEST.sha256").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(files, key=lambda p: p.name)),
                                       encoding="utf-8")
    print(f"sealed {pack}: {len(files)} files, {len(lib)} requirements · manifest {manifest_hash(pack)}")


def cmd_library(pack: str):
    probs = integrity(pack)
    lib = load_pack(pack)
    meta = pack_meta(pack)
    by_gate = {g: sum(1 for r in lib.values() if r["gate"] == g) for g in meta["gates"]}
    by_code = {c: sum(1 for r in lib.values() if r["code"] == c) for c in CODE_LEVELS}
    print(f"{meta['name']} {meta.get('version', '')}: {len(lib)} requirements · manifest {manifest_hash(pack)}")
    print("by gate: " + " · ".join(f"{g} {n}" for g, n in by_gate.items()))
    print("verifiable in code: " + " · ".join(f"{c} {n}" for c, n in by_code.items()))
    empty = [i for i, r in lib.items() if not r["text"]]
    if empty:
        probs.append(f"{len(empty)} requirements without text: {', '.join(sorted(empty, key=id_key)[:10])}")
    maps, xerr = load_crosswalk(pack)
    if maps or xerr:
        print(f"crosswalk: {len(maps)} maps · " + " · ".join(
            f"{target_label(t)} {sum(1 for m in maps if m['target'] == t)}" for t in sorted({m['target'] for m in maps})))
    probs += [f"{XWALK}: {x}" for x in xerr]
    for p in probs:
        print(f"INTEGRITY ERROR: {p}")
    if probs:
        sys.exit(1)


def cmd_crosswalk(pack: str):
    lib = load_pack(pack)
    maps, errors = load_crosswalk(pack)
    if not (pack_dir(pack) / XWALK).exists():
        print(f"{pack}: no {XWALK} (requirements are verified independently of other standards)")
    else:
        print(f"{pack} crosswalk: {len(maps)} valid maps")
        for t in sorted({m["target"] for m in maps}):
            ms = [m for m in maps if m["target"] == t]
            print(f"  -> {target_label(t)}{'' if t == 'asvs' or installed(t) else ' (not installed: inert)'}: "
                  + " · ".join(f"{r} {sum(1 for m in ms if m['rel'] == r)}" for r in RELS))
    mapped = {(m["id"], m["target"]) for m in maps}
    hints = []
    for i, r in sorted(lib.items(), key=lambda kv: id_key(kv[0])):
        for tag, ref in re.findall(r"\b([A-Z][A-Za-z]+)\s+([\w.-]+)", r["cross"] or ""):
            tgt = "asvs" if tag.upper() == "ASVS" else next((p for p in (f"pci-{tag.lower()}", tag.lower()) if installed(p)), "")
            if not tgt or (i, tgt) not in mapped:
                hints.append(f"{i} -> {tag} {ref}")
    if hints:
        print(f"{len(hints)} 'Cross-standard' hints in the pack text without a reviewed map (add them with a rel):")
        print("  " + "\n  ".join(hints[:40]) + ("\n  …" if len(hints) > 40 else ""))
    for e in errors:
        print(f"ERROR: {e}")
    if errors:
        sys.exit(1)


def cmd_list(pack: str, ids: set, gate: str, as_json: bool):
    lib = load_pack(pack)
    sel = sorted((r for r in lib.values() if (not ids or r["id"] in ids) and (not gate or r["gate"] == gate)),
                 key=lambda r: id_key(r["id"]))
    if as_json:
        print(json.dumps(sel, ensure_ascii=False, indent=1))
        return
    grp = None
    for r in sel:
        if r["group"] != grp:
            grp = r["group"]
            print(f"\n## {r['group']} {r['group_title']}  ({r['file']})")
        print(f"- {r['id']} [gate {r['gate']} · code {r['code']}] {r['text']}")
        if r["look_for"] and r["look_for"] != "n/a":
            print(f"    look for: {r['look_for']}")
        if r["applies_if"]:
            print(f"    applies if: {r['applies_if']}")


def parse_gates(pack: str, raw: str) -> list:
    meta = pack_meta(pack)
    if not raw:
        die("--gates required. Ask the owner which apply (comma-separated; 'all' is always included):\n"
            + "\n".join(f"  {g}: {q}" for g, q in meta["gates"].items()))
    gates = ["all"] + [g.strip() for g in raw.split(",") if g.strip() and g.strip() != "all"]
    bad = [g for g in gates if g not in meta["gates"]]
    if bad:
        die(f"unknown gate(s) {', '.join(bad)}; valid: {', '.join(meta['gates'])}")
    return list(dict.fromkeys(gates))


def cmd_skeleton(pack: str, root: Path, gates_raw: str, force: bool):
    lib = load_pack(pack)
    gates = parse_gates(pack, gates_raw)
    p = root / rel_profile(pack)
    if p.exists() and not force:
        die(f"{p} exists; use --force to overwrite (this discards edits)")
    meta = pack_meta(pack)
    rows = []
    for i, r in lib.items():
        if r["gate"] in gates:
            rows.append({"id": i, "status": "needs_info", "owner": "", "reason": "not reviewed yet"})
        else:
            rows.append({"id": i, "status": "not_applicable", "owner": "",
                         "reason": f"gate '{r['gate']}' not selected ({meta['gates'][r['gate']]})"})
    write_profile(p, pack, root, gates, rows, lib, "skeleton")
    n = sum(1 for r in rows if r["status"] == "needs_info")
    print(f"skeleton: {len(rows)} requirements written to {rel_profile(pack).as_posix()} · gates {', '.join(gates)} · "
          f"{n} to review (needs_info) · {len(rows) - n} not_applicable by gate")


def validate(pack: str, root: Path) -> tuple:
    lib = load_pack(pack)
    meta = pack_meta(pack)
    p = root / rel_profile(pack)
    if not p.exists():
        return [f"no profile at {rel_profile(pack).as_posix()}"], [], {}
    prof = read_profile(p)
    pm, rows = prof["meta"], prof["rows"]
    errors, warnings = [], []
    if pm.get("pack") != pack:
        errors.append(f"profile pack '{pm.get('pack')}' is not '{pack}'")
    gates = [g.strip() for g in pm.get("gates", "").split(",") if g.strip()]
    bad = [g for g in gates if g not in meta["gates"]]
    if not gates or bad:
        errors.append(f"gates missing or invalid ({', '.join(bad) or 'none'}); valid: {', '.join(meta['gates'])}")
    seen = {}
    for r in rows:
        i = r["id"]
        if i not in lib:
            errors.append(f"{i}: not a requirement id of pack {pack}")
            continue
        if i in seen:
            errors.append(f"{i}: duplicated")
        seen[i] = r
        if r["gate"] != lib[i]["gate"]:
            errors.append(f"{i}: gate '{r['gate']}' in profile but '{lib[i]['gate']}' in the pack")
        if r["status"] not in STATUSES:
            errors.append(f"{i}: status '{r['status']}' invalid ({'|'.join(STATUSES)})")
            continue
        if lib[i]["gate"] not in gates and r["status"] != "not_applicable":
            errors.append(f"{i}: gate '{lib[i]['gate']}' not selected, so the row must be not_applicable")
        if r["status"] in ("not_applicable", "delegated", "conditional", "needs_info") and len(r["reason"]) < 5:
            errors.append(f"{i}: {r['status']} requires a reason")
        if r["status"] in ("applicable", "delegated") and not r["owner"]:
            errors.append(f"{i}: owner required for {r['status']}")
        if r["status"] == "applicable" and code_owned(r["owner"]) and lib[i]["code"] == "no":
            warnings.append(f"{i}: owner BE but the pack marks it not verifiable in code (it will be listed as manual evidence)")
    missing = sorted((i for i in lib if i not in seen), key=id_key)
    if missing:
        errors.append(f"{len(missing)} requirements missing from profile: {', '.join(missing[:15])}" + (" …" if len(missing) > 15 else ""))
    if not pm.get("dictionary", "").endswith(f"(manifest {manifest_hash(pack)})"):
        warnings.append("the pack changed since this profile was generated (manifest differs): review new/changed requirements")
    if pm.get("project_context_sha256") and pm["project_context_sha256"] != ctx_hash(root):
        warnings.append("PROJECT_CONTEXT.md changed since this profile was generated: review/regenerate the profile")
    if not pm.get("approved_by"):
        warnings.append(f"profile not approved yet (run standards.py approve {pack} --by <name> after human review)")
    pending = [i for i, r in seen.items() if r["status"] == "needs_info"]
    if pending:
        warnings.append(f"{len(pending)} requirements still needs_info")
    totals = {s: sum(1 for r in seen.values() if r["status"] == s) for s in STATUSES}
    return errors, warnings, {"gates": gates, "totals": totals, "rows": seen, "meta": pm}


def cmd_validate(pack: str, root: Path):
    errors, warnings, info = validate(pack, root)
    if info:
        t = info["totals"]
        print(f"{pack} profile (gates {', '.join(info['gates'])}): {sum(t.values())} requirements · "
              + " · ".join(f"{k} {v}" for k, v in t.items()))
    for w in warnings:
        print(f"warning: {w}")
    for e in errors:
        print(f"ERROR: {e}")
    print("VALID" if not errors else f"INVALID ({len(errors)} errors)")
    sys.exit(1 if errors else 0)


def cmd_approve(pack: str, root: Path, by: str):
    errors, _, _ = validate(pack, root)
    if errors:
        die(f"cannot approve an invalid profile; run standards.py validate {pack}")
    p = root / rel_profile(pack)
    by = cell(by)[:120]
    text = p.read_text(encoding="utf-8")
    text = re.sub(r"^- \*\*approved_by\*\*:.*$", lambda m: f"- **approved_by**: {by}", text, flags=re.M)
    text = re.sub(r"^- \*\*approved_on\*\*:.*$", f"- **approved_on**: {dt.date.today().isoformat()}", text, flags=re.M)
    text = re.sub(r"^- \*\*project_context_sha256\*\*:.*$", f"- **project_context_sha256**: {ctx_hash(root)}", text, flags=re.M)
    p.write_text(text, encoding="utf-8")
    print(f"approved by {by}")


def code_owned(owner: str) -> bool:
    return bool({o.strip().upper() for o in owner.split(",")} & CODE_OWNERS)


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:24] or "x"


def signatures(pack: str, root: Path, ids: list, rows: dict, lib: dict) -> dict:
    import incremental
    kit = Path(__file__).resolve().parents[1]
    prompt = [(kit / p).read_text(encoding="utf-8") for p in ("agents/standards-verifier.md", "skills/core/SKILL.md")]
    base = incremental.digest(prompt, ctx_hash(root), manifest_hash(pack))
    return {i: incremental.digest(base, lib[i]["text"], rows[i]["status"], rows[i]["owner"], rows[i]["reason"]) for i in ids}


def cmd_plan(pack: str, root: Path, batch: int = 12, incremental_run: bool = False):
    import incremental
    errors, warnings, info = validate(pack, root)
    if errors:
        die(f"profile invalid; run standards.py validate {pack}")
    lib = load_pack(pack)
    agent, fixed = {}, []
    for i, r in sorted(info["rows"].items(), key=lambda kv: id_key(kv[0])):
        st, q = r["status"], lib[i]
        in_code = q["code"] in ("yes", "partial")
        if st in ("applicable", "conditional") and in_code and (code_owned(r["owner"]) or st == "conditional" and not r["owner"]):
            agent.setdefault(q["group"], []).append(i)
        elif st == "not_applicable":
            fixed.append({"id": i, "verdict": "NOT_APPLICABLE", "note": r["reason"]})
        elif st == "needs_info":
            fixed.append({"id": i, "verdict": "NOT_VERIFIABLE", "note": f"profile needs_info: {r['reason']}"})
        else:
            why = "not verifiable in code per the pack" if not in_code else f"owner {r['owner'] or '?'} — evidence lives outside this repository"
            fixed.append({"id": i, "verdict": "MANUAL_REVIEW", "note": f"{st}; {why}",
                          "evidence_required": q["evidence_if_not_code"] if q["evidence_if_not_code"] not in ("", "n/a") else ""})
    out = root / ".devsecops" / "out"
    sigs = signatures(pack, root, [i for ids in agent.values() for i in ids], info["rows"], lib)
    snap = incremental.snapshot(root)
    carry, previous, touched = {}, {}, []
    if incremental_run:
        carry, previous, full, touched = incremental.split(incremental.load_cache(out / f"std-{pack}-cache.json"), sigs, snap)
        agent = {g: [i for i in ids if i in full] for g, ids in agent.items()}
        agent = {g: ids for g, ids in agent.items() if ids}
    batches = []
    for grp, ids in agent.items():
        n = -(-len(ids) // batch)
        size = -(-len(ids) // n)
        for k in range(n):
            part = ids[k * size:(k + 1) * size]
            if part:
                batches.append({"name": f"std-{pack}-{slug(grp)}-{k + 1}", "group": grp,
                                "files": sorted({lib[i]["file"] for i in part}), "ids": part})
    batches += [{**b, "group": "recheck", "files": sorted({lib[i]["file"] for i in b["ids"]})}
                for b in incremental.recheck_batches(f"std-{pack}-recheck", previous, touched)]
    # Reuse: for requirements a reviewed crosswalk marks `equal`, hand the verifier the target's verdict and evidence
    # from this run so it confirms instead of searching from scratch. The verdict stays its own (score checks evidence).
    maps = [m for m in load_crosswalk(pack)[0] if m["rel"] == "equal"]
    tres = {t: target_results(root, t) for t in {m["target"] for m in maps}}
    reused = 0
    for b in batches:
        rel = {}
        for i in b["ids"]:
            for m in (m for m in maps if m["id"] == i):
                t = tres[m["target"]].get(m["target_id"])
                if t and t.get("verdict") in ("PASS", "FAIL"):
                    rel.setdefault(i, []).append({
                        "target": m["target"], "target_id": m["target_id"], "verdict": t["verdict"],
                        "evidence": [f"{e.get('file')}:{e.get('line')}" for e in t.get("evidence", [])
                                     if isinstance(e, dict) and e.get("check") == "ok"][:5],
                        "searched": [str(x)[:160] for x in t.get("searched", [])][:5]})
        if rel:
            b["related"] = rel
            reused += len(rel)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"std-{pack}-plan.json").write_text(json.dumps({"pack": pack, "gates": info["gates"], "batches": batches,
                                                           "fixed": fixed, "warnings": warnings, "carried": carry, "previous": previous,
                                                           "signatures": sigs, "snapshot": snap},
                                                          ensure_ascii=False, indent=1), encoding="utf-8")
    if incremental_run:
        print(f"{pack} incremental: {len(carry)} carried over · {len(previous)} to re-check")
    print(f"{pack} plan: {sum(len(b['ids']) for b in batches)} requirements to verify in code in {len(batches)} batches · "
          f"{len(fixed)} resolved without code (manual/N-A/needs_info)"
          + (f" · {reused} with an equivalent verdict to confirm (crosswalk)" if reused else ""))
    for w in warnings:
        print(f"warning: {w}")


def apply_crosswalk(pack: str, root: Path, results: dict, expected: dict) -> dict:
    """Fill or check rows verified in code with what equivalent requirements of other standards proved.
    Own NOT_VERIFIABLE -> the implied verdict; own PASS vs implied FAIL -> FAIL (the most restrictive result applies);
    own FAIL vs implied PASS -> FAIL kept, conflict recorded. Rows resolved by the profile are never touched."""
    maps = load_crosswalk(pack)[0]
    tres = {t: target_results(root, t) for t in {m["target"] for m in maps}}
    stats = {"maps": len(maps), "inferred": 0, "conflicts": 0}
    for i in sorted({m["id"] for m in maps} & set(expected), key=id_key):
        imps = []
        for m in (m for m in maps if m["id"] == i):
            t = tres[m["target"]].get(m["target_id"])
            v = implied(m["rel"], t.get("verdict")) if t else None
            if v:
                imps.append((v, m, t))
        if not imps:
            continue
        v, m, t = next((x for x in imps if x[0] == "FAIL"), imps[0])
        ref = f"{target_label(m['target'])} {m['target_id']} ({m['rel']})"
        cur = results[i]
        src = f"crosswalk:{m['target']}:{m['target_id']}"
        ev = [e for e in t.get("evidence", []) if isinstance(e, dict) and e.get("check") == "ok"][:5]
        if cur["verdict"] == "NOT_VERIFIABLE":
            results[i] = {**cur, "verdict": v, "source": src, "evidence": ev, "searched": t.get("searched", [])[:5],
                          "note": f"Inferred from {ref} = {v}: {str(t.get('note', ''))[:300]} "
                                  f"(own verification: {cur['note'][:200]})"}
            stats["inferred"] += 1
        elif cur["verdict"] == "PASS" and v == "FAIL":
            results[i] = {**cur, "verdict": "FAIL", "source": src, "evidence": ev + cur.get("evidence", []),
                          "conflict": f"own verification PASS; {ref} is FAIL",
                          "note": f"{ref} is FAIL, so this requirement cannot pass (most restrictive result applies): "
                                  f"{str(t.get('note', ''))[:300]}"}
            stats["conflicts"] += 1
        elif cur["verdict"] == "FAIL" and v == "PASS":
            results[i] = {**cur, "conflict": f"{ref} is PASS; own FAIL kept (most restrictive result applies)"}
            stats["conflicts"] += 1
    return stats


def apply_findings(pack: str, root: Path, results: dict) -> int:
    """An open finding tagged with a requirement proves it fails, whatever the code review or the profile concluded
    (except not_applicable rows, which only get the link)."""
    try:
        fj = json.loads((root / ".devsecops" / "out" / "findings.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    linked = {}
    for f in fj.get("findings", []) if isinstance(fj, dict) else []:
        if isinstance(f, dict) and f.get("status") == "open" and isinstance(f.get("standards"), dict):
            for i in f["standards"].get(pack, []) if isinstance(f["standards"].get(pack), list) else []:
                linked.setdefault(str(i), []).append(str(f.get("id")))
    n = 0
    for i, fids in linked.items():
        if i not in results:
            continue
        cur = {**results[i], "findings": sorted(set(fids))}
        if cur["verdict"] in ("PASS", "NOT_VERIFIABLE", "MANUAL_REVIEW"):
            cur = {**cur, "verdict": "FAIL", "source": "findings",
                   "note": f"Open finding(s) {', '.join(cur['findings'])} violate this requirement "
                           f"(previous verdict {results[i]['verdict']}: {results[i]['note'][:300]})"}
            n += 1
        results[i] = cur
    return n


def cmd_score(pack: str, root: Path):
    import incremental
    from findings import check_snippet_ev, npath, to_int, is_comment_only
    out = root / ".devsecops" / "out"
    try:
        plan = json.loads((out / f"std-{pack}-plan.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        die(f"no plan; run standards.py plan {pack} first")
    lib = load_pack(pack)
    meta = pack_meta(pack)
    expected = {i: b["name"] for b in plan["batches"] for i in b["ids"]}
    results = {f["id"]: {**f, "source": "profile"} for f in plan["fixed"] if f["id"] in lib}
    raw = {}
    for p in sorted((out / "parts").glob(f"std-{pack}-*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        for v in d.get("verdicts", []) if isinstance(d, dict) and isinstance(d.get("verdicts"), list) else []:
            # a verdict only counts in the part file of the batch that owns the id (no cross-batch overrides)
            if isinstance(v, dict) and v.get("id") in expected and expected[v["id"]] == p.stem:
                raw[v["id"]] = v
    for i, part in expected.items():
        v = raw.get(i, {})
        if v:
            v = incremental.reuse_unchanged(v, plan.get("previous", {}).get(i))
        verdict = str(v.get("verdict", "")).upper()
        ev = [e for e in v.get("evidence", []) if isinstance(e, dict)] if isinstance(v.get("evidence"), list) else []
        checked = []
        for e in ev[:20]:
            e2 = {"file": npath(e.get("file")), "line": to_int(e.get("line")), "snippet": str(e.get("snippet", ""))[:3000]}
            ok = check_snippet_ev(e2, root, "", require_loc=False) == "ok" and not is_comment_only(e2["snippet"])
            checked.append({**e2, "check": "ok" if ok else "failed"})
        good = [c for c in checked if c["check"] == "ok"]
        searched = [str(x)[:200] for x in v.get("searched", [])][:20] if isinstance(v.get("searched"), list) else []
        note = str(v.get("note", ""))[:600]
        if verdict not in VERDICTS or verdict == "MANUAL_REVIEW":
            verdict, note = "NOT_VERIFIABLE", "not assessed by the verifier" if not v else f"invalid verdict; {note}"
        elif verdict == "PASS" and not good:
            verdict, note = "NOT_VERIFIABLE", f"PASS claimed without verifiable code evidence (downgraded). {note}"
        elif verdict == "FAIL" and not good and len(searched) < 2:
            verdict, note = "NOT_VERIFIABLE", f"FAIL claimed without code evidence or a search trail (downgraded). {note}"
        elif verdict == "NOT_APPLICABLE" and not searched and not good:
            verdict, note = "NOT_VERIFIABLE", f"NOT_APPLICABLE needs the searched locations (downgraded). {note}"
        results[i] = {"id": i, "verdict": verdict, "note": note, "evidence": checked, "searched": searched, "source": part}
    for i, prev in plan.get("carried", {}).items():
        results[i] = {**prev, "source": "carried",
                      "evidence": [{**e, "check": "ok" if check_snippet_ev(e, root, "", require_loc=False) == "ok" else "failed"}
                                   for e in prev.get("evidence", [])]}
    expected = {**expected, **{i: "carried" for i in plan.get("carried", {})}}
    if "signatures" in plan:
        import incremental
        assessed_now = set(raw) | set(plan.get("carried", {}))
        incremental.save_cache(out / f"std-{pack}-cache.json", {i: results[i] for i in assessed_now},
                               plan["signatures"], plan["snapshot"])
    xw = apply_crosswalk(pack, root, results, expected)
    xw["from_findings"] = apply_findings(pack, root, results)
    rows = []
    for i, r in sorted(results.items(), key=lambda kv: id_key(kv[0])):
        q = lib[i]
        rows.append({**r, "group": f"{q['group']} {q['group_title']}".strip(), "gate": q["gate"], "code": q["code"],
                     "text": q["text"], "evidence_required": r.get("evidence_required", "")})
    totals = {k: sum(1 for r in rows if r["verdict"] == k) for k in VERDICTS}
    by_grp = {}
    for r in rows:
        by_grp.setdefault(r["group"], {k: 0 for k in VERDICTS})[r["verdict"]] += 1
    assessed = totals["PASS"] + totals["FAIL"]
    result = {"pack": pack, "standard": f"{meta['name']} {meta.get('version', '')}".strip(), "gates": plan.get("gates", []),
              "generated": dt.datetime.now().isoformat(timespec="seconds"), "totals": totals, "by_group": by_grp,
              "requirements": rows, "profile_warnings": plan.get("warnings", []), "crosswalk": xw,
              "summary": f"{totals['PASS']} PASS · {totals['FAIL']} FAIL of {assessed} verified in code; "
                         f"{totals['MANUAL_REVIEW']} need evidence outside the repo; {totals['NOT_VERIFIABLE']} not verifiable; "
                         f"{totals['NOT_APPLICABLE']} not applicable — of {len(rows)} requirements in the profile"
                         + (f" ({xw['inferred']} inferred from equivalent requirements, {xw['conflicts']} conflicts, "
                            f"{xw['from_findings']} failed by open findings)"
                            if xw["inferred"] or xw["conflicts"] or xw["from_findings"] else "")
                         + (f" ({len(plan['carried'])} carried over from the previous run)" if plan.get("carried") else "")}
    (out / f"std-{pack}.json").write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{pack}: " + result["summary"])


def csv_safe(v) -> str:
    v = str(v or "")
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v  # no formula injection in spreadsheet tools


def write_ciso_csv(p: Path, rows: list, ref) -> int:
    """CISO Assistant audit import (Data wizard -> Compliance assessment, sheet 'Requirements'): one row per requirement,
    matched on ref_id. The GRC's own mapping engine then propagates results to mapped frameworks."""
    with p.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ref_id", "compliance_result", "requirement_progress", "observations"])
        for r in rows:
            result, progress = CISO.get(r.get("verdict"), ("not_assessed", "to_do"))
            ev = ", ".join(f"{e.get('file')}:{e.get('line')}" for e in r.get("evidence", []) or []
                           if isinstance(e, dict) and e.get("check") == "ok")
            obs = " · ".join(x for x in (
                f"[DevSecOps kit: {r.get('verdict')} · {r.get('source', '')}] {r.get('note', '')}".strip(),
                f"code evidence: {ev}" if ev else "", f"findings: {', '.join(r['findings'])}" if r.get("findings") else "",
                f"conflict: {r['conflict']}" if r.get("conflict") else "",
                f"evidence required: {r['evidence_required']}" if r.get("evidence_required") else "") if x)
            w.writerow([csv_safe(x) for x in (ref(r["id"]), result, progress, obs[:4000])])
    return len(rows)


REVERSE = {"equal": "equal", "subset": "superset", "superset": "subset", "intersect": "intersect"}
ASVS_LIB = "urn:owasp:risk:library:owasp-asvs-5.0.0"
ASVS_FW = "urn:owasp:risk:framework:owasp-asvs-5.0.0"
STRENGTH = {"alta": 8, "high": 8, "media": 5, "medium": 5, "baja": 3, "low": 3}


def urn_part(s: str) -> str:
    """A string usable as the last URN segment in CISO Assistant (lowercase; [0-9a-z()._:-])."""
    return re.sub(r"-{2,}", "-", re.sub(r"[^0-9a-z()._:-]+", "-", s.lower())).strip("-") or "x"


def ciso_urns(pack: str) -> dict:
    return {"lib": f"urn:local:risk:library:{pack}", "fw": f"urn:local:risk:framework:{pack}",
            "node": lambda i: f"urn:local:risk:req_node:{pack}:{urn_part(i)}",
            "map": f"urn:local:risk:library:mapping-{pack}-and-asvs-5.0.0"}


def write_yaml(p: Path, data: dict):
    # JSON is valid YAML: stdlib only, and the CISO Assistant loader (PyYAML) reads it unchanged.
    p.write_text("# Generated by the DevSecOps kit (standards.py ciso-library). Do not edit: regenerate.\n"
                 + json.dumps(data, ensure_ascii=True, indent=1) + "\n", encoding="utf-8")


def cmd_ciso_library(pack: str, out_dir: str, version: int):
    """CISO Assistant libraries built from the sealed pack: the framework (gates -> implementation groups) and, when
    the pack has a crosswalk, the mapping library to ASVS 5.0.0 in both directions (CISO infers from source to target,
    so the '-revert' set lets ASVS audit results flow into this framework)."""
    meta, lib = pack_meta(pack), load_pack(pack)
    u = ciso_urns(pack)
    out = Path(out_dir) if out_dir else pack_dir(pack) / "ciso"
    out.mkdir(parents=True, exist_ok=True)
    today = dt.date.today().isoformat()
    head = {"locale": "en", "version": version, "publication_date": today,
            "provider": str(meta.get("owner") or pack), "packager": "devsecops-kit",
            "copyright": str(meta.get("license") or "")}
    nodes, groups = [], {}
    for i, r in sorted(lib.items(), key=lambda kv: (id_key(kv[1]["group"]), id_key(kv[0]))):
        g = r["group"]
        if g not in groups:
            groups[g] = f"urn:local:risk:req_node:{pack}:grp-{urn_part(g)}"
            nodes.append({"urn": groups[g], "assessable": False, "depth": 1, "ref_id": g,
                          "name": r["group_title"] or g})
        parent, depth, cur = groups[g], 2, i
        while "." in cur:  # nearest existing parent requirement: 5-3.3.1 -> 5-3.3 -> 5-3
            cur = cur.rsplit(".", 1)[0]
            if cur in lib and lib[cur]["group"] == g:
                parent = u["node"](cur)
                depth = next(n["depth"] for n in nodes if n["urn"] == parent) + 1
                break
        ann = " · ".join(x for x in (
            f"Verifiable in code: {r['code']}",
            f"Evidence if not code-verifiable: {r['evidence_if_not_code']}" if r["evidence_if_not_code"] not in ("", "n/a") else "",
            f"What to look for in code: {r['look_for']}" if r["look_for"] not in ("", "n/a") else "",
            f"Applies if: {r['applies_if']}" if r["applies_if"] else "",
            f"Source: {r['source']}" if r["source"] else "") if x)
        nodes.append({"urn": u["node"](i), "assessable": True, "depth": depth, "parent_urn": parent, "ref_id": i,
                      "description": r["text"], "annotation": ann, "implementation_groups": [r["gate"]]})
    fw_name = f"{meta['name']} {meta.get('version', '')}".strip()
    framework = {"urn": u["lib"], "ref_id": pack, "name": fw_name,
                 "description": f"{fw_name} — requirement library generated from the sealed DevSecOps kit pack "
                                f"(manifest {manifest_hash(pack)}). ref_ids match the kit's results (standards.py export --grc ciso).",
                 **head, "objects": {"framework": {
                     "urn": u["fw"], "ref_id": pack, "name": fw_name, "description": fw_name,
                     "implementation_groups_definition": [{"ref_id": g, "name": g, "description": q}
                                                          for g, q in meta["gates"].items()],
                     "requirement_nodes": nodes}}}
    fp = out / f"{pack}.yaml"
    write_yaml(fp, framework)
    print(f"framework: {fp.as_posix()} · {len(lib)} requirements in {len(groups)} groups · "
          f"implementation groups {', '.join(meta['gates'])}")
    maps, xerr = load_crosswalk(pack)
    if xerr:
        die(f"{XWALK} has errors: " + "; ".join(xerr[:5]))
    maps = [m for m in maps if m["target"] == "asvs"]
    if not maps:
        print(f"no {XWALK} maps to ASVS: no mapping library written")
        return
    asvs_node = lambda a: f"urn:owasp:risk:req_node:owasp-asvs-5.0.0:v{a}"

    def link(src, dst, rel, m):
        d = {"source_requirement_urn": src, "target_requirement_urn": dst, "relationship": rel}
        if m["rationale"]:
            d["rationale"] = m["rationale"]
        return d

    raw = {(m["id"], m["target_id"]): m for m in json.loads((pack_dir(pack) / XWALK).read_text(encoding="utf-8"))["maps"]
           if isinstance(m, dict) and m.get("target") == "asvs"}
    fwd, rev = [], []
    for m in sorted(maps, key=lambda m: (id_key(m["id"]), id_key(m["target_id"]))):
        conf = str((raw.get((m["id"], m["target_id"])) or raw.get((m["id"], "V" + m["target_id"])) or {}).get("confianza", "")).lower()
        a, b = link(u["node"](m["id"]), asvs_node(m["target_id"]), m["rel"], m), \
            link(asvs_node(m["target_id"]), u["node"](m["id"]), REVERSE[m["rel"]], m)
        if conf in STRENGTH:
            a["strength_of_relationship"] = b["strength_of_relationship"] = STRENGTH[conf]
        fwd.append(a)
        rev.append(b)
    name = f"{fw_name} <-> OWASP ASVS 5.0.0"
    mapping = {"urn": u["map"], "ref_id": f"mapping-{pack}-and-asvs-5.0.0", "name": name,
               "description": f"Reviewed crosswalk of the DevSecOps kit (manifest {manifest_hash(pack)}). "
                              f"The -revert set carries ASVS audit results into {fw_name}.",
               **head, "dependencies": [u["lib"], ASVS_LIB], "objects": {"requirement_mapping_sets": [
                   {"urn": f"urn:local:risk:req_mapping_set:mapping-{pack}-and-asvs-5.0.0",
                    "ref_id": f"mapping-{pack}-and-asvs-5.0.0", "name": name, "source_framework_urn": u["fw"],
                    "target_framework_urn": ASVS_FW, "requirement_mappings": fwd},
                   {"urn": f"urn:local:risk:req_mapping_set:mapping-{pack}-and-asvs-5.0.0-revert",
                    "ref_id": f"mapping-{pack}-and-asvs-5.0.0-revert", "name": f"OWASP ASVS 5.0.0 <-> {fw_name}",
                    "source_framework_urn": ASVS_FW, "target_framework_urn": u["fw"], "requirement_mappings": rev}]}}
    mp = out / f"mapping-{pack}-and-asvs-5.0.0.yaml"
    write_yaml(mp, mapping)
    print(f"mapping:   {mp.as_posix()} · {len(fwd)} links each way · load it after the framework and ASVS 5.0.0")


def cmd_export(pack: str, root: Path, grc: str = ""):
    out = root / ".devsecops" / "out"
    try:
        res = json.loads((out / f"std-{pack}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        die(f"no results; run standards.py score {pack} first")
    if grc:
        if grc != "ciso":
            die(f"unknown --grc '{grc}' (supported: ciso)")
        p = out / f"std-{pack}-ciso.csv"
        n = write_ciso_csv(p, res["requirements"], str)
        print(f"exported {n} requirement results to {p.relative_to(root).as_posix()} (CISO Assistant audit import; "
              f"the framework's ref_ids must be the pack ids)")
        return
    lib = load_pack(pack)
    rows = [r for r in res["requirements"] if r["verdict"] in ("MANUAL_REVIEW", "NOT_VERIFIABLE")]
    p = out / f"std-{pack}-evidence.csv"
    with p.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ref_id", "group", "requirement", "evidence_required", "kit_verdict", "kit_note", "source"])
        for r in rows:
            w.writerow([csv_safe(x) for x in (r["id"], r["group"], r["text"], r.get("evidence_required") or
                                              lib.get(r["id"], {}).get("evidence_if_not_code", ""),
                                              r["verdict"], r["note"], lib.get(r["id"], {}).get("source", ""))])
    print(f"exported {len(rows)} manual-evidence rows to {p.relative_to(root).as_posix()}")


def main():
    ap = argparse.ArgumentParser(description="External standard packs: profiles and verification")
    ap.add_argument("command", choices=["packs", "seal", "library", "list", "skeleton", "validate", "approve", "plan",
                                        "score", "export", "crosswalk", "ciso-library"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--gates", default="")
    ap.add_argument("--grc", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--version", type=int, default=1)
    ap.add_argument("--gate", default="")
    ap.add_argument("--ids", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--incremental", action="store_true")
    ap.add_argument("--by", default="")
    a = ap.parse_args()
    if a.command == "packs":
        return cmd_packs()
    if not a.args:
        die(f"{a.command} needs a pack id (see: standards.py packs)")
    pack = a.args[0]
    pack_dir(pack)
    if a.command == "seal":
        return cmd_seal(pack)
    if a.command == "library":
        return cmd_library(pack)
    require_intact(pack)
    if a.command == "crosswalk":
        return cmd_crosswalk(pack)
    if a.command == "ciso-library":
        return cmd_ciso_library(pack, a.out, a.version)
    if a.command == "list":
        return cmd_list(pack, set(a.ids.split(",")) - {""}, a.gate, a.json)
    root = Path(a.args[1] if len(a.args) > 1 else ".").resolve()
    if a.command == "skeleton":
        return cmd_skeleton(pack, root, a.gates, a.force)
    if a.command == "validate":
        return cmd_validate(pack, root)
    if a.command == "approve":
        if not a.by.strip():
            die("--by <name/role> required")
        return cmd_approve(pack, root, a.by)
    if a.command == "plan":
        return cmd_plan(pack, root, incremental_run=a.incremental)
    if a.command == "score":
        return cmd_score(pack, root)
    return cmd_export(pack, root, a.grc.strip().lower())


if __name__ == "__main__":
    main()
