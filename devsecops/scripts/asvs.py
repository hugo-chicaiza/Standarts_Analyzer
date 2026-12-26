#!/usr/bin/env python3
"""OWASP ASVS 5.0.0 engine: per-project requirement profiles and verification scoring (stdlib only).

The requirement text lives verbatim in references/asvs/5.0.0/ (CC BY-SA 4.0, never edited; MANIFEST.sha256 guards it).
This script does every mechanical step so the LLM only makes judgments:

  python asvs.py library                         verify library integrity, print counts per level
  python asvs.py list [--level L2] [--ids 8.2.1,8.2.2] [--chapter V8]   print exact requirement text for agents
  python asvs.py skeleton [project] --level L2   write .devsecops/requirements/asvs-profile.md with EVERY requirement
                                                 at that level as needs_info (guarantees completeness)
  python asvs.py validate [project]              ids exist, levels match, complete for target level, reasons present,
                                                 stale vs PROJECT_CONTEXT, approval recorded
  python asvs.py import <legacy.md> [project] --level L2   convert a hand-made profile (Aplica/Delegado/Condicional/No aplica)
  python asvs.py compare <profileA.md> <profileB.md>        agreement between two profiles
  python asvs.py approve [project] --by "<name/role>"       record human approval (after review)
  python asvs.py plan [project]                  split the profile: what agents must verify in code vs manual evidence
  python asvs.py score [project]                 validate agent verdicts mechanically -> .devsecops/out/asvs.json
  python asvs.py export [project] --grc ciso     every requirement result as a CISO Assistant audit import (ref_id V<id>)
"""
import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIB = HERE.parent / "references" / "asvs" / "5.0.0"
sys.path.insert(0, str(HERE))

REQ_LINE = re.compile(r"^- \*\*(\d+\.\d+\.\d+)\*\* \[L([123])\] (.+)$")
SECTION = re.compile(r"^## (V\d+\.\d+) (.+)$")
CHAPTER = re.compile(r"^# (V\d+) (.+)$")
ID_RX = re.compile(r"^\d+\.\d+\.\d+$")
STATUSES = ["applicable", "delegated", "conditional", "not_applicable", "needs_info"]
VERDICTS = ["PASS", "FAIL", "NOT_VERIFIABLE", "NOT_APPLICABLE", "MANUAL_REVIEW"]
CODE_OWNERS = {"BE", "BACKEND", "API", "APP", "CODE"}
PROFILE_REL = Path(".devsecops") / "requirements" / "asvs-profile.md"


# ---------------------------------------------------------------- library
def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def library_integrity() -> list:
    problems = []
    man = LIB / "MANIFEST.sha256"
    if not man.exists():
        return ["MANIFEST.sha256 missing"]
    for line in man.read_text(encoding="utf-8").splitlines():
        h, _, name = line.partition("  ")
        p = LIB / name
        if not p.exists():
            problems.append(f"missing {name}")
        elif sha(p) != h:
            problems.append(f"modified {name} (chapter files must not be edited)")
    return problems


def library_hash() -> str:
    return hashlib.sha256((LIB / "MANIFEST.sha256").read_bytes()).hexdigest()[:16]


def load_library() -> dict:
    reqs = {}
    for f in sorted(LIB.glob("v[0-9][0-9]-*.md")):
        chapter = section = section_title = ""
        for line in f.read_text(encoding="utf-8").splitlines():
            if m := CHAPTER.match(line):
                chapter = f"{m.group(1)} {m.group(2)}"
            elif m := SECTION.match(line):
                section, section_title = m.group(1), m.group(2)
            elif m := REQ_LINE.match(line):
                reqs[m.group(1)] = {"id": m.group(1), "level": int(m.group(2)), "text": m.group(3).strip(),
                                    "chapter": chapter, "section": section, "section_title": section_title,
                                    "file": f.name}
    return reqs


def id_key(i: str):
    return tuple(int(x) for x in i.split("."))


def expand_ids(text: str) -> list:
    """'6.2.1–6.2.10, 6.2.12' -> ids. Accepts '-' or '–' ranges within the same section."""
    out = []
    for part in re.split(r"[,;]", text):
        part = part.strip().strip("`*")
        m = re.match(r"^(\d+)\.(\d+)\.(\d+)\s*[–-]\s*(?:(\d+)\.(\d+)\.)?(\d+)$", part)
        if m:
            a, b, c = int(m.group(1)), int(m.group(2)), int(m.group(3))
            end = int(m.group(6))
            out += [f"{a}.{b}.{n}" for n in range(c, end + 1)]
        elif ID_RX.match(part):
            out.append(part)
    return out


# ---------------------------------------------------------------- profile io
def profile_path(root: Path) -> Path:
    return root / PROFILE_REL


def ctx_hash(root: Path) -> str:
    p = root / ".devsecops" / "PROJECT_CONTEXT.md"
    return sha(p)[:16] if p.exists() else "absent"


def read_profile(p: Path) -> dict:
    meta, rows = {}, []
    for line in p.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^- \*\*?(\w[\w_ ]*)\*?\*?:\s*(.*)$", line)
        if m and not rows:
            meta[m.group(1).strip().lower().replace(" ", "_")] = m.group(2).strip().strip("`")
            continue
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if cells and ID_RX.match(cells[0].strip("*")):
                rows.append({"id": cells[0].strip("*"), "level": cells[1] if len(cells) > 1 else "",
                             "status": (cells[2] if len(cells) > 2 else "").lower(),
                             "owner": cells[3] if len(cells) > 3 else "", "reason": cells[4] if len(cells) > 4 else ""})
    return {"meta": meta, "rows": rows}


def write_profile(p: Path, project: str, level: int, rows: list, lib: dict, root: Path, source: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    by_ch = {}
    for r in sorted(rows, key=lambda r: id_key(r["id"])):
        by_ch.setdefault(lib[r["id"]]["chapter"] if r["id"] in lib else "Unknown", []).append(r)
    L = [f"# ASVS profile — {project}", "",
         "<!-- Generated and validated by the DevSecOps kit (scripts/asvs.py). Edit status/owner/reason freely, then run",
         "     `asvs.py validate` and `asvs.py approve`. Requirement text is NOT stored here: it is read from the kit's",
         "     verbatim OWASP ASVS 5.0.0 library, so it can never drift from the standard. -->", "",
         f"- **target_level**: L{level}",
         f"- **dictionary**: OWASP ASVS 5.0.0 (manifest {library_hash()})",
         f"- **project_context_sha256**: {ctx_hash(root)}",
         f"- **generated**: {dt.date.today().isoformat()} ({source})",
         "- **approved_by**: ", "- **approved_on**: ", "",
         "Statuses: applicable · delegated (an external provider executes it; the team configures it and keeps evidence) ·",
         "conditional (reason states the condition) · not_applicable (reason required) · needs_info (question in reason).",
         "Owner: BE (backend code) · FE · Infra · Doc · IdP/vendor name. Only rows whose owner includes BE are verified in code.", ""]
    for ch, rs in by_ch.items():
        L += [f"## {ch}", "", "| id | level | status | owner | reason |", "|---|---|---|---|---|"]
        for r in rs:
            reason = str(r.get("reason", "")).replace("|", "/").replace("\n", " ")
            L.append(f"| {r['id']} | L{lib[r['id']]['level'] if r['id'] in lib else '?'} | {r['status']} | {r.get('owner', '')} | {reason} |")
        L.append("")
    p.write_text("\n".join(L), encoding="utf-8")


# ---------------------------------------------------------------- commands
def intros(ids: list) -> list:
    """Chapter objective and section scope of these requirements, verbatim: they frame how each one is read."""
    lib, out = load_library(), []
    wanted = {lib[i]["section"] for i in ids if i in lib}
    for f in sorted({lib[i]["file"] for i in ids if i in lib}):
        objective, scope, key = [], {}, None
        for line in (LIB / f).read_text(encoding="utf-8").splitlines():
            m = re.match(r"^## (?:(V\d+\.\d+)\b|(Chapter objective))", line)
            if line.startswith("## "):
                key = (m.group(1) or "objective") if m else None
            elif key == "objective":
                objective.append(line)
            elif key and not line.startswith(("- **", "Requirements:", "Section scope:")):
                scope.setdefault(key, []).append(line)
        chapter = f.split("-")[0]
        if "".join(objective).strip():
            out.append(f"Chapter objective ({chapter}):\n" + "\n".join(objective).strip())
        for sec, lines in scope.items():
            if sec in wanted and "".join(lines).strip():
                out.append(f"Section scope {sec}:\n" + "\n".join(lines).strip())
    return out


def cmd_library():
    probs = library_integrity()
    lib = load_library()
    by = {l: sum(1 for r in lib.values() if r["level"] == l) for l in (1, 2, 3)}
    print(f"ASVS 5.0.0 library: {len(lib)} requirements (L1 {by[1]}, L2 {by[2]}, L3 {by[3]}) · manifest {library_hash()}")
    for p in probs:
        print(f"INTEGRITY ERROR: {p}")
    if probs or len(lib) != 345:
        sys.exit(1)


def cmd_list(level, ids, chapter, as_json):
    lib = load_library()
    sel = [r for r in lib.values() if (not level or r["level"] <= level) and (not ids or r["id"] in ids)
           and (not chapter or r["chapter"].split()[0] == chapter.upper())]
    sel.sort(key=lambda r: id_key(r["id"]))
    if as_json:
        print(json.dumps(sel, ensure_ascii=False, indent=1))
        return
    sec = None
    for r in sel:
        if r["section"] != sec:
            sec = r["section"]
            print(f"\n## {r['section']} {r['section_title']}  ({r['file']})")
        print(f"- {r['id']} [L{r['level']}] {r['text']}")


def cmd_skeleton(root: Path, level: int, force: bool):
    lib = load_library()
    p = profile_path(root)
    if p.exists() and not force:
        sys.exit(f"{p} exists; use --force to overwrite (this discards edits)")
    rows = [{"id": i, "status": "needs_info", "owner": "", "reason": "not reviewed yet"} for i, r in lib.items() if r["level"] <= level]
    write_profile(p, root.name, level, rows, lib, root, "skeleton")
    print(f"skeleton: {len(rows)} requirements at L{level} written to {PROFILE_REL.as_posix()} (all needs_info)")


def validate(root: Path, p: Path = None) -> tuple:
    lib = load_library()
    p = p or profile_path(root)
    if not p.exists():
        return [f"no profile at {PROFILE_REL.as_posix()}"], [], {}
    prof = read_profile(p)
    meta, rows = prof["meta"], prof["rows"]
    errors, warnings = [], []
    m = re.match(r"L?([123])", meta.get("target_level", ""))
    if not m:
        errors.append("target_level missing or invalid (L1|L2|L3)")
        level = 2
    else:
        level = int(m.group(1))
    seen = {}
    for r in rows:
        i = r["id"]
        if i not in lib:
            errors.append(f"{i}: not an ASVS 5.0.0 requirement id")
            continue
        if i in seen:
            errors.append(f"{i}: duplicated")
        seen[i] = r
        lv = re.sub(r"\D", "", r["level"])
        if lv and int(lv) != lib[i]["level"]:
            errors.append(f"{i}: level L{lv} in profile but L{lib[i]['level']} in ASVS")
        if lib[i]["level"] > level:
            warnings.append(f"{i}: L{lib[i]['level']} requirement above target L{level} (kept as extra scope)")
        if r["status"] not in STATUSES:
            errors.append(f"{i}: status '{r['status']}' invalid ({'|'.join(STATUSES)})")
        if r["status"] in ("not_applicable", "delegated", "conditional", "needs_info") and len(r["reason"]) < 5:
            errors.append(f"{i}: {r['status']} requires a reason")
        if r["status"] in ("applicable", "delegated") and not r["owner"]:
            errors.append(f"{i}: owner required for {r['status']}")
    missing = sorted((i for i, x in lib.items() if x["level"] <= level and i not in seen), key=id_key)
    if missing:
        errors.append(f"{len(missing)} requirements at L{level} missing from profile: {', '.join(missing[:15])}"
                      + (" …" if len(missing) > 15 else ""))
    if meta.get("project_context_sha256") and meta["project_context_sha256"] != ctx_hash(root):
        warnings.append("PROJECT_CONTEXT.md changed since this profile was generated: review/regenerate the profile")
    if not meta.get("approved_by"):
        warnings.append("profile not approved yet (run asvs.py approve --by <name> after human review)")
    pending = [i for i, r in seen.items() if r["status"] == "needs_info"]
    if pending:
        warnings.append(f"{len(pending)} requirements still needs_info")
    totals = {s: sum(1 for r in seen.values() if r["status"] == s) for s in STATUSES}
    return errors, warnings, {"level": level, "totals": totals, "rows": seen, "meta": meta}


def cmd_validate(root: Path, p: Path = None):
    errors, warnings, info = validate(root, p)
    if info:
        t = info["totals"]
        print(f"profile L{info['level']}: {sum(t.values())} requirements · " + " · ".join(f"{k} {v}" for k, v in t.items()))
        owners = {}
        for r in info["rows"].values():
            if r["status"] == "applicable":
                key = ", ".join(sorted({o.strip() for o in r["owner"].split(",") if o.strip()})) or "?"
                owners[key] = owners.get(key, 0) + 1
        if owners:
            print("applicable by owner: " + " · ".join(f"{k} {v}" for k, v in sorted(owners.items(), key=lambda kv: -kv[1])))
    for w in warnings:
        print(f"warning: {w}")
    for e in errors:
        print(f"ERROR: {e}")
    print("VALID" if not errors else f"INVALID ({len(errors)} errors)")
    sys.exit(1 if errors else 0)


LEGACY_STATUS = [(r"requisitos que aplican|^#+ *\d*\.? *aplica", "applicable"), (r"delegad", "delegated"),
                 (r"condicional", "conditional"), (r"no aplica", "not_applicable")]


def cmd_import(src: Path, root: Path, level: int):
    """Convert a hand-made profile (tables grouped under Aplica / Delegados / Condicionales / No aplican headings)."""
    lib = load_library()
    status, rows, unknown, mismatch = None, {}, [], []
    for line in src.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            h = line.lower()
            status = next((s for rx, s in LEGACY_STATUS if re.search(rx, h)), None)
            continue
        if not status or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not cells or cells[0].lower() in ("id", "ids") or set(cells[0]) <= set("-: "):
            continue
        ids = expand_ids(cells[0])
        if not ids:
            continue
        if status == "applicable" and len(cells) >= 5:
            owner, reason, lvl = cells[-1], f"{cells[3]}"[:300], cells[1]
        else:
            owner = "IdP" if status == "delegated" else ""
            reason, lvl = cells[-1][:300], ""
        for i in ids:
            if i not in lib:
                unknown.append(i)
                continue
            if lvl and re.sub(r"\D", "", lvl) and int(re.sub(r"\D", "", lvl)) != lib[i]["level"]:
                mismatch.append(f"{i} ({lvl} vs L{lib[i]['level']})")
            rows[i] = {"id": i, "status": status, "owner": owner, "reason": reason}
    in_level = {i for i, r in lib.items() if r["level"] <= level}
    missing = sorted(in_level - set(rows), key=id_key)
    for i in missing:
        rows[i] = {"id": i, "status": "needs_info", "owner": "", "reason": "not covered by the imported profile — review"}
    write_profile(profile_path(root), root.name, level, list(rows.values()), lib, root, f"imported from {src.name}")
    print(f"imported {len(rows) - len(missing)} requirements from {src.name}; added {len(missing)} missing as needs_info")
    if unknown:
        print(f"WARNING: {len(unknown)} ids in the source are not ASVS 5.0.0 ids (dropped): {', '.join(sorted(set(unknown), key=id_key))}")
    if mismatch:
        print(f"WARNING: level mismatch vs ASVS: {', '.join(mismatch)}")
    if missing:
        print(f"WARNING: missing from source (L{level}): {', '.join(missing)}")


def cmd_compare(a: Path, b: Path):
    pa, pb = read_profile(a), read_profile(b)
    ra, rb = {r["id"]: r for r in pa["rows"]}, {r["id"]: r for r in pb["rows"]}
    common = sorted(set(ra) & set(rb), key=id_key)
    agree = [i for i in common if ra[i]["status"] == rb[i]["status"]]
    print(f"A={a.name} ({len(ra)}) · B={b.name} ({len(rb)}) · common {len(common)} · same status {len(agree)} "
          f"({100 * len(agree) / max(len(common), 1):.0f}%)")
    matrix = {}
    for i in common:
        matrix[(ra[i]["status"], rb[i]["status"])] = matrix.get((ra[i]["status"], rb[i]["status"]), 0) + 1
    print("status A -> status B : count")
    for (sa, sb), n in sorted(matrix.items(), key=lambda kv: -kv[1]):
        print(f"  {sa:15} -> {sb:15} : {n}{'' if sa == sb else '   <- differs'}")
    diffs = [i for i in common if ra[i]["status"] != rb[i]["status"]]
    for i in diffs[:60]:
        print(f"  {i}: A={ra[i]['status']} ({ra[i]['reason'][:60]}) | B={rb[i]['status']} ({rb[i]['reason'][:60]})")
    only_a, only_b = sorted(set(ra) - set(rb), key=id_key), sorted(set(rb) - set(ra), key=id_key)
    if only_a:
        print(f"only in A: {', '.join(only_a)}")
    if only_b:
        print(f"only in B: {', '.join(only_b)}")


def cmd_approve(root: Path, by: str):
    errors, warnings, _ = validate(root)
    if errors:
        sys.exit("cannot approve an invalid profile; run asvs.py validate")
    p = profile_path(root)
    text = p.read_text(encoding="utf-8")
    text = re.sub(r"^- \*\*approved_by\*\*:.*$", f"- **approved_by**: {by}", text, flags=re.M)
    text = re.sub(r"^- \*\*approved_on\*\*:.*$", f"- **approved_on**: {dt.date.today().isoformat()}", text, flags=re.M)
    text = re.sub(r"^- \*\*project_context_sha256\*\*:.*$", f"- **project_context_sha256**: {ctx_hash(root)}", text, flags=re.M)
    p.write_text(text, encoding="utf-8")
    print(f"approved by {by}")


def code_owned(owner: str) -> bool:
    return bool({o.strip().upper() for o in owner.split(",")} & CODE_OWNERS)


def signatures(root: Path, ids: list, rows: dict, lib: dict) -> dict:
    import incremental
    kit = Path(__file__).resolve().parents[1]
    prompt = [(kit / p).read_text(encoding="utf-8") for p in ("agents/asvs-verifier.md", "skills/core/SKILL.md")]
    base = incremental.digest(prompt, ctx_hash(root))
    return {i: incremental.digest(base, lib[i]["text"], rows[i]["status"], rows[i]["owner"], rows[i]["reason"]) for i in ids}


def cmd_plan(root: Path, batch: int = 14, incremental_run: bool = False):
    import incremental
    errors, warnings, info = validate(root)
    if errors:
        sys.exit("profile invalid; run asvs.py validate")
    lib = load_library()
    agent, fixed = {}, []
    for i, r in sorted(info["rows"].items(), key=lambda kv: id_key(kv[0])):
        st = r["status"]
        if st in ("applicable", "conditional") and (code_owned(r["owner"]) or st == "conditional" and not r["owner"]):
            agent.setdefault(lib[i]["chapter"].split()[0], []).append(i)
        elif st == "not_applicable":
            fixed.append({"id": i, "verdict": "NOT_APPLICABLE", "note": r["reason"]})
        elif st == "needs_info":
            fixed.append({"id": i, "verdict": "NOT_VERIFIABLE", "note": f"profile needs_info: {r['reason']}"})
        else:  # delegated, or applicable but owned outside the repo (FE/Infra/Doc/IdP)
            fixed.append({"id": i, "verdict": "MANUAL_REVIEW",
                          "note": f"{st}; owner {r['owner'] or '?'} — evidence lives outside this repository"})
    out = root / ".devsecops" / "out"
    sigs = signatures(root, [i for ids in agent.values() for i in ids], info["rows"], lib)
    snap = incremental.snapshot(root)
    carry, previous, touched = {}, {}, []
    if incremental_run:
        carry, previous, full, touched = incremental.split(incremental.load_cache(out / "asvs-cache.json"), sigs, snap)
        agent = {ch: [i for i in ids if i in full] for ch, ids in agent.items()}
        agent = {ch: ids for ch, ids in agent.items() if ids}
    batches = []
    for ch, ids in agent.items():
        n = -(-len(ids) // batch)  # ceil: balanced batches, never a 1-item tail batch
        size = -(-len(ids) // n)
        for k in range(n):
            part = ids[k * size:(k + 1) * size]
            if part:
                batches.append({"name": f"asvs-{ch}-{k + 1}".lower(), "chapter": ch, "ids": part})
    # re-checks are light: batch them across chapters, or the number of agent processes would barely drop
    batches += [{**b, "chapter": ",".join(sorted({lib[i]["chapter"].split()[0] for i in b["ids"]}, key=lambda c: int(c[1:])))}
                for b in incremental.recheck_batches("asvs-recheck", previous, touched)]
    out.mkdir(parents=True, exist_ok=True)
    (out / "asvs-plan.json").write_text(json.dumps({"level": info["level"], "batches": batches, "fixed": fixed,
                                                    "warnings": warnings, "carried": carry, "previous": previous, "signatures": sigs,
                                                    "snapshot": snap}, indent=1), encoding="utf-8")
    if incremental_run:
        print(f"asvs incremental: {len(carry)} carried over · {len(previous)} to re-check")
    print(f"asvs plan: {sum(len(b['ids']) for b in batches)} requirements to verify in code in {len(batches)} batches · "
          f"{len(fixed)} resolved without code (manual/N-A/needs_info)")
    for w in warnings:
        print(f"warning: {w}")


def cmd_score(root: Path):
    import incremental
    from findings import check_snippet_ev, npath, to_int, is_comment_only
    out = root / ".devsecops" / "out"
    plan = json.loads((out / "asvs-plan.json").read_text(encoding="utf-8"))
    lib = load_library()
    expected = {i: b["name"] for b in plan["batches"] for i in b["ids"]}
    results = {f["id"]: {**f, "source": "profile"} for f in plan["fixed"]}
    raw = {}
    for p in sorted((out / "parts").glob("asvs-*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        for v in d.get("verdicts", []) if isinstance(d, dict) else []:
            # a crossed id is decided only by the cross: no other part may override it
            owner = expected.get(v.get("id"), "") if isinstance(v, dict) else ""
            if owner and (p.stem == owner or not owner.endswith("-cross")):
                raw[v["id"]] = (v, p.stem)
    for i, part in expected.items():
        v, src = raw.get(i, ({}, part))
        if v:
            v = incremental.reuse_unchanged(v, plan.get("previous", {}).get(i))
        verdict = str(v.get("verdict", "")).upper()
        ev = [e for e in v.get("evidence", []) if isinstance(e, dict)] if isinstance(v.get("evidence"), list) else []
        checked = []
        for e in ev:
            e2 = {"file": npath(e.get("file")), "line": to_int(e.get("line")), "snippet": str(e.get("snippet", ""))[:3000]}
            ok = check_snippet_ev(e2, root, "", require_loc=False) == "ok" and not is_comment_only(e2["snippet"])
            checked.append({**e2, "check": "ok" if ok else "failed"})
        good = [c for c in checked if c["check"] == "ok"]
        searched = [str(s)[:200] for s in v.get("searched", [])] if isinstance(v.get("searched"), list) else []
        note = str(v.get("note", ""))[:600]
        if verdict not in VERDICTS:
            verdict, note = "NOT_VERIFIABLE", "not assessed by the verifier" if not v else f"invalid verdict; {note}"
        elif verdict == "PASS" and not good:
            verdict, note = "NOT_VERIFIABLE", f"PASS claimed without verifiable code evidence (downgraded). {note}"
        elif verdict == "FAIL" and not good and len(searched) < 2:
            verdict, note = "NOT_VERIFIABLE", f"FAIL claimed without code evidence or a search trail (downgraded). {note}"
        elif verdict == "NOT_APPLICABLE" and not searched and not good:
            verdict, note = "NOT_VERIFIABLE", f"NOT_APPLICABLE needs the searched locations (downgraded). {note}"
        results[i] = {"id": i, "verdict": verdict, "note": note, "evidence": checked, "searched": searched, "source": src}
    for i, prev in plan.get("carried", {}).items():
        results[i] = {**prev, "source": "carried",
                      "evidence": [{**e, "check": "ok" if check_snippet_ev(e, root, "", require_loc=False) == "ok" else "failed"}
                                   for e in prev.get("evidence", [])]}
    if "signatures" in plan:
        import incremental
        assessed_now = {i for i in expected if i in raw} | set(plan.get("carried", {}))
        incremental.save_cache(out / "asvs-cache.json", {i: results[i] for i in assessed_now},
                               plan["signatures"], plan["snapshot"])
    # runtime evidence (DAST) settles requirements that code review cannot (headers, TLS, cookies, exposed docs...)
    dast = {}
    try:
        dast = (json.loads((out / "dast.json").read_text(encoding="utf-8")) or {}).get("asvs", {})
    except (OSError, ValueError):
        pass
    for i, dv in dast.items():
        if i not in results or dv.get("verdict") not in ("PASS", "FAIL"):
            continue
        cur = results[i]
        if cur["verdict"] in ("MANUAL_REVIEW", "NOT_VERIFIABLE") or (cur["verdict"] == "PASS" and dv["verdict"] == "FAIL"):
            results[i] = {**cur, "verdict": dv["verdict"], "source": f"dast:{dv.get('target')}",
                          "note": f"Runtime check '{dv.get('check')}' on {dv.get('target')}: {dv.get('message', '')}"
                                  + (f" (code review said {cur['verdict']})" if cur["verdict"] == "PASS" else ""),
                          "runtime_evidence": dv.get("evidence", [])}
    rows = []
    for i, r in sorted(results.items(), key=lambda kv: id_key(kv[0])):
        rows.append({**r, "level": lib[i]["level"], "chapter": lib[i]["chapter"], "text": lib[i]["text"]})
    totals = {k: sum(1 for r in rows if r["verdict"] == k) for k in VERDICTS}
    by_ch = {}
    for r in rows:
        c = by_ch.setdefault(r["chapter"], {k: 0 for k in VERDICTS})
        c[r["verdict"]] += 1
    assessed = totals["PASS"] + totals["FAIL"]
    result = {"standard": "OWASP ASVS 5.0.0", "target_level": plan["level"], "generated": dt.datetime.now().isoformat(timespec="seconds"),
              "totals": totals, "by_chapter": by_ch, "requirements": rows, "profile_warnings": plan.get("warnings", []),
              "summary": f"{totals['PASS']} PASS · {totals['FAIL']} FAIL of {assessed} verified in code; "
                         f"{totals['MANUAL_REVIEW']} need evidence outside the repo; {totals['NOT_VERIFIABLE']} not verifiable; "
                         f"{totals['NOT_APPLICABLE']} not applicable — of {len(rows)} requirements in the L{plan['level']} profile"
                         + (f" ({len(plan['carried'])} carried over from the previous run)" if plan.get("carried") else "")}
    (out / "asvs.json").write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print("asvs: " + result["summary"])


def cmd_export(root: Path, grc: str):
    from standards import write_ciso_csv
    if grc != "ciso":
        sys.exit(f"unknown --grc '{grc}' (supported: ciso)")
    out = root / ".devsecops" / "out"
    try:
        res = json.loads((out / "asvs.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        sys.exit("no results; run asvs.py score first")
    p = out / "asvs-ciso.csv"
    n = write_ciso_csv(p, res["requirements"], lambda i: f"V{i}")
    print(f"exported {n} requirement results to {p.relative_to(root).as_posix()} (CISO Assistant audit import, "
          f"framework OWASP ASVS 5.0.0)")


def main():
    ap = argparse.ArgumentParser(description="OWASP ASVS 5.0.0 profiles and verification")
    ap.add_argument("command", choices=["library", "list", "skeleton", "validate", "import", "compare", "approve", "plan", "score",
                                        "export"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--level", default=None)
    ap.add_argument("--ids", default="")
    ap.add_argument("--chapter", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--incremental", action="store_true")
    ap.add_argument("--by", default="")
    ap.add_argument("--profile", default="")
    ap.add_argument("--grc", default="ciso")
    a = ap.parse_args()
    lvl = int(re.sub(r"\D", "", a.level)) if a.level else None
    if a.command == "library":
        return cmd_library()
    probs = library_integrity()
    if probs:
        sys.exit("ASVS library integrity check failed: " + "; ".join(probs))
    if a.command == "list":
        return cmd_list(lvl, set(a.ids.split(",")) - {""}, a.chapter, a.json)
    if a.command == "compare":
        return cmd_compare(Path(a.args[0]), Path(a.args[1]))
    if a.command == "import":
        return cmd_import(Path(a.args[0]), Path(a.args[1] if len(a.args) > 1 else ".").resolve(), lvl or 2)
    root = Path(a.args[0] if a.args else ".").resolve()
    if a.command == "skeleton":
        return cmd_skeleton(root, lvl or 2, a.force)
    if a.command == "validate":
        return cmd_validate(root, Path(a.profile) if a.profile else None)
    if a.command == "approve":
        if not a.by:
            sys.exit("--by <name/role> required")
        return cmd_approve(root, a.by)
    if a.command == "plan":
        return cmd_plan(root, incremental_run=a.incremental)
    if a.command == "export":
        return cmd_export(root, a.grc.strip().lower())
    return cmd_score(root)


if __name__ == "__main__":
    main()
