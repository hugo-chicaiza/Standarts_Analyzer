#!/usr/bin/env python3
"""Verify crossed requirements once: <project>/.devsecops/standards/cross.json (made by Standar_align/cross.py).

  cross_kit.py plan [project] [asvs|pack ...]     take crossed ids out of the ASVS/pack batches and batch them by control
  cross_kit.py expand [project]   turn the verdicts per check into one verdict per requirement, for the normal scoring

A requirement passes only if every check that cites it passes. Ids the cross does not cover, or whose text no longer
matches the installed standard, are verified the normal way.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import asvs  # noqa: E402
import standards  # noqa: E402

CHECKS_PER_BATCH = 25
squash = lambda s: re.sub(r"[\s\xad\-*`]+", "", s)


def plan_files(out: Path) -> dict:
    """key -> plan file: 'asvs' and every planned pack."""
    found = {"asvs": out / "asvs-plan.json"} if (out / "asvs-plan.json").exists() else {}
    for f in sorted(out.glob("std-*-plan.json")):
        found[f.name[4:-len("-plan.json")]] = f
    return found


def installed(key: str) -> tuple:
    """(source tags, id -> installed text) of one standard."""
    if key == "asvs":
        return None, {i: r["text"] for i, r in asvs.load_library().items()}
    blocks = standards.raw_blocks(key)
    tags = {i: m.group(1) for i, b in blocks.items() if (m := re.match(r"### \[([^\]]+)\]", b))}
    return tags, blocks


def resolve(cross: dict, plans: dict) -> dict:
    """source in the cross ('SSS:C3-1', 'asvs-v07:7.1.1') -> (standard key, id) for ids planned in this run."""
    found, stale = {}, []
    wanted = {s for c in cross["controls"] for k in c["checks"] for s in k["sources"]}
    for key, plan in plans.items():
        ids = {i for b in plan["batches"] for i in b["ids"]}
        tags, texts = installed(key)
        for source in wanted:
            tag, _, rid = source.partition(":")
            if rid not in ids or not (key == "asvs" or tags.get(rid) == tag):
                continue
            text = re.sub(r"^\[L\d\]\s*", "", cross.get("texts", {}).get(source, ""))
            if text and squash(text) in squash(texts[rid]):
                found[source] = (key, rid)
            elif key != "asvs" or tag.lower().startswith(("asvs", "avsv", "5.")):  # else: a pack id that looks like ASVS
                stale.append(source)
    unknown = sorted({s.partition(":")[0] for s in wanted if s not in found and s not in stale})
    if unknown:
        print(f"note: part of the cross was not used in this run (standard not planned or ids not applicable): "
              f"{', '.join(unknown[:8])}")
    if stale:
        print(f"warning: {len(stale)} crossed requirement(s) differ from the installed text and are verified one by one: "
              f"{', '.join(sorted(stale)[:8])}")
    return found


def select(cross: dict, found: dict) -> tuple:
    """Ids worth crossing and the controls (restricted to their planned sources) that fully cover them."""
    shared = set()
    for c in cross["controls"]:
        present = {found[s] for k in c["checks"] for s in k["sources"] if s in found}
        if len(present) > 1:
            shared |= present
    controls = []
    for c in cross["controls"]:
        checks = [{**k, "sources": [s for s in k["sources"] if found.get(s) in shared]} for k in c["checks"]]
        checks = [k for k in checks if k["sources"]]
        if checks:
            controls.append({"id": c["id"], "title": c["title"], "requirement": c.get("requirement", ""), "checks": checks})
    return shared, controls


def cmd_plan(root: Path, keys: list) -> None:
    out = root / ".devsecops" / "out"
    cross = json.loads((root / ".devsecops" / "standards" / "cross.json").read_text(encoding="utf-8"))
    plans = {k: json.loads(f.read_text(encoding="utf-8")) for k, f in plan_files(out).items() if not keys or k in keys}
    found = resolve(cross, plans)
    shared, controls = select(cross, found)
    for old in (out / "parts").glob("_cross-*.json"):
        old.unlink()
    for key, plan in plans.items():
        mine = sorted(i for k, i in shared if k == key)
        for b in plan["batches"]:
            b["ids"] = [i for i in b["ids"] if i not in mine]
            if "previous" in b:
                b["previous"] = {i: v for i, v in b["previous"].items() if i not in mine}
        plan["batches"] = [b for b in plan["batches"] if b["ids"]]
        if mine:  # no agent runs this batch: expand writes its part file
            prefix = "asvs" if key == "asvs" else f"std-{key}"
            plan["batches"].append({"name": f"{prefix}-cross", "ids": mine, "group": "cross", "chapter": "", "files": []})
        plan_files(out)[key].write_text(json.dumps(plan, indent=1), encoding="utf-8")
    batches, size = [], CHECKS_PER_BATCH
    for c in controls:
        if size + len(c["checks"]) > CHECKS_PER_BATCH:
            batches.append({"name": f"_cross-{len(batches) + 1}", "controls": []})
            size = 0
        batches[-1]["controls"].append(c)
        size += len(c["checks"])
    (out / "cross-plan.json").write_text(json.dumps(
        {"batches": batches, "ids": {s: list(v) for s, v in found.items() if v in shared}}, indent=1), encoding="utf-8")
    print(f"cross: {len(shared)} requirements verified through {len(controls)} shared controls in {len(batches)} batches")


def combine(verdicts: list) -> dict:
    """The checks citing one requirement -> its verdict."""
    if not verdicts or any(v is None for v in verdicts):
        status = "NOT_VERIFIABLE"
    else:
        seen = {str(v.get("verdict", "")).upper() for v in verdicts}
        status = ("FAIL" if "FAIL" in seen else "NOT_APPLICABLE" if seen == {"NOT_APPLICABLE"}
                  else "PASS" if seen <= {"PASS", "NOT_APPLICABLE"} else "NOT_VERIFIABLE")
    if any(v and str(v.get("verdict", "")).upper() == "FAIL" for v in verdicts):
        status = "FAIL"  # a proven failure stands even if another check is unanswered
    used = [v for v in verdicts if v and (status != "FAIL" or str(v.get("verdict", "")).upper() == "FAIL")]

    def join(key):
        return [x for v in used for x in (v.get(key) if isinstance(v.get(key), list) else [])]

    note = "; ".join(f"{v.get('id')}: {v.get('note', '')}" for v in used)
    return {"verdict": status, "note": note[:600], "evidence": join("evidence"), "searched": join("searched")}


def backed(v: dict, root: Path) -> dict:
    """Same rules as the normal scoring, applied per check so one check cannot pass on another's evidence."""
    from findings import check_snippet_ev, is_comment_only, npath, to_int
    good = []
    for e in v.get("evidence") if isinstance(v.get("evidence"), list) else []:
        if isinstance(e, dict):
            e2 = {"file": npath(e.get("file")), "line": to_int(e.get("line")), "snippet": str(e.get("snippet", ""))}
            if check_snippet_ev(e2, root, "", require_loc=False) == "ok" and not is_comment_only(e2["snippet"]):
                good.append(e2)
    searched = v.get("searched") if isinstance(v.get("searched"), list) else []
    status = str(v.get("verdict", "")).upper()
    proven = {"PASS": bool(good), "FAIL": bool(good) or len(searched) >= 2, "NOT_APPLICABLE": bool(good or searched)}
    if not proven.get(status, True):
        return {**v, "verdict": "NOT_VERIFIABLE", "note": f"{status} without verifiable evidence. {v.get('note', '')}",
                "evidence": [], "searched": searched}
    return {**v, "evidence": good, "searched": searched}


def cmd_expand(root: Path) -> None:
    out = root / ".devsecops" / "out"
    plan = json.loads((out / "cross-plan.json").read_text(encoding="utf-8"))
    answers, findings = {}, []
    for b in plan["batches"]:
        try:
            d = json.loads((out / "parts" / f"{b['name']}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        ids = {k["id"] for c in b["controls"] for k in c["checks"]}
        answers.update({v["id"]: backed(v, root) for v in d.get("verdicts", []) if isinstance(v, dict) and v.get("id") in ids})
        findings += [f for f in d.get("findings", []) if isinstance(f, dict)]
    checks = [k for b in plan["batches"] for c in b["controls"] for k in c["checks"]]
    by_check = {k["id"]: k["sources"] for k in checks}
    for f in findings:
        refs = [plan["ids"][s] for s in by_check.get(f.pop("check", None), []) if s in plan["ids"]]
        if not refs:
            continue
        f["asvs"] = sorted({rid for key, rid in refs if key == "asvs"} | set([f["asvs"]] if isinstance(f.get("asvs"), str) else f.get("asvs") or []))
        for key, rid in refs:
            if key != "asvs":
                f.setdefault("standards", {}).setdefault(key, [])
                if rid not in f["standards"][key]:
                    f["standards"][key].append(rid)
    per_key = {}
    for key, rid in sorted({tuple(v) for v in plan["ids"].values()}):
        sources = {s for s, v in plan["ids"].items() if tuple(v) == (key, rid)}
        mine = [answers.get(k["id"]) for k in checks if sources & set(k["sources"])]
        per_key.setdefault(key, []).append({"id": rid, **combine(mine)})
    for n, (key, verdicts) in enumerate(sorted(per_key.items())):
        name = "asvs-cross" if key == "asvs" else f"std-{key}-cross"
        (out / "parts" / f"{name}.json").write_text(
            json.dumps({"verdicts": verdicts, "findings": findings if n == 0 else []}, indent=1), encoding="utf-8")
    print(f"cross: {len(answers)} of {len(checks)} checks answered -> verdicts for "
          f"{sum(map(len, per_key.values()))} requirements")


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] not in ("plan", "expand"):
        sys.exit(__doc__)
    root = Path(args[1] if len(args) > 1 else ".").resolve()
    if args[0] == "plan":
        cmd_plan(root, args[2:])
    else:
        cmd_expand(root)


if __name__ == "__main__":
    main()
