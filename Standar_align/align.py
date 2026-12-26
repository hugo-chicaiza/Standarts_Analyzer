#!/usr/bin/env python3
"""Standar_align: which requirements of a standard apply to a project, and why.

The model only classifies (id, class, fact ids, owner, short reason). Everything else is this script: numbering the
project facts, gate questions, batching, quoting, checking, the report and the DevSecOps kit profile draft.

  align.py pack <library_dir> <pack-id> --prefix LOPDP [--gate name=question]   library -> unsealed kit pack
  align.py init <work> <pack-id> --context context.md      number the facts, list the gate questions
  align.py batches <work>                                  after answering work/gates.json (yes|no|unknown)
  align.py run <work> [--model sonnet] [--budget 1]        PAID: one short `claude -p` per batch still unanswered
  align.py check <work>                                    validate the answers (no AI)
  align.py report <work>                                   applicability.md: by class, plus the open questions
  align.py profile <work> --project <dir>                  draft kit profile in <work> (never writes the project)
  align.py compare <work> --profile <file.md>              disagreements with an existing kit profile
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
# inside the kit repository, or as a sibling folder of it
_FOUND = next((p for p in (HERE.parent / "devsecops", HERE.parent / "KIT_DevSecOps" / "devsecops") if p.is_dir()),
              HERE.parent / "devsecops")
KIT = Path(os.environ.get("DEVSECOPS_KIT", _FOUND)).resolve()
sys.path.insert(0, str(KIT / "scripts"))
import standards  # noqa: E402  (the kit owns the pack format and the profile rules)

STATUS = {"applies": "applicable", "conditional": "conditional", "missing_fact": "needs_info",
          "not_applicable": "not_applicable", "informative": "not_applicable"}
OWNERS = {"BE", "FE", "Infra", "Doc", "vendor"}
BATCH = 20


def die(msg):
    sys.exit(f"align: {msg}")


def load(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        die(f"{p}: {e}")


def save(p: Path, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def facts_of(text: str) -> dict:
    """Every non-empty, non-heading line of the context is a citable fact, with the section it sits in."""
    facts, section = {}, ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#"):
            section = s.lstrip("# ")
        elif len(s) > 3 and not re.fullmatch(r"[|\-: ]+|```.*", s):
            facts[f"H-{len(facts) + 1:03d}"] = {"section": section, "text": s}
    return facts


def cmd_pack(src: Path, pack: str, prefix: str, gates: list):
    if not standards.PACK_RX.match(pack):
        die("pack id: lowercase letters, digits, '-'")
    dest = standards.LIBS / pack
    if dest.exists():
        die(f"{dest} exists; remove it yourself if you mean to rebuild it")
    files = [f for f in sorted(src.rglob("*.md")) if f.name.startswith(prefix)]
    if not files:
        die(f"no {prefix}*.md under {src}")
    g = {"all": "always"}
    g.update(dict(x.split("=", 1) for x in gates))
    dest.mkdir(parents=True)
    for f in files:
        shutil.copyfile(f, dest / f.name)
    save(dest / "pack.json", {"id": pack, "name": prefix, "version": "as in source", "owner": "see source",
                              "license": "internal use; do not redistribute", "gates": g})
    lib = standards.load_pack(pack)
    dup = [i for i, r in lib.items() if r["dup"]]
    print(f"pack {pack}: {len(lib)} requirements from {len(files)} files in {dest}")
    if dup:
        print(f"warning: {len(dup)} duplicated ids (only the first is kept): {', '.join(dup[:8])}")
    repealed = [i for i, r in lib.items() if re.search(r"\(\s*derogad|\brepealed\b", r["text"], re.I)]
    if repealed:
        print(f"warning: text says repealed/derogado, check by hand: {', '.join(repealed[:12])}")
    print(f"NOT sealed: review the files, then run  python {KIT / 'scripts' / 'standards.py'} seal {pack}")


def cmd_init(work: Path, pack: str, context: Path):
    if (work / "align.json").exists():
        die(f"{work} is already initialised")
    standards.load_pack(pack)
    text = context.read_text(encoding="utf-8-sig")
    save(work / "align.json", {"pack": pack, "context": str(context.resolve())})
    save(work / "facts.json", facts_of(text))
    meta = standards.pack_meta(pack)
    save(work / "gates.json", {g: {"question": q, "answer": "yes" if g == "all" else "unknown", "facts": []}
                               for g, q in meta["gates"].items()})
    print(f"{len(facts_of(text))} facts. Answer yes|no|unknown in {work / 'gates.json'}, then: align.py batches {work}")


def state(work: Path):
    a = load(work / "align.json")
    return a, standards.load_pack(a["pack"]), load(work / "facts.json"), load(work / "gates.json")


def by_gate(lib, gates):
    """Requirements settled by a gate answer alone (no AI), and those the model must judge."""
    fixed, todo = {}, []
    for i, r in lib.items():
        ans = gates.get(r["gate"], {}).get("answer", "unknown")
        if ans == "yes":
            todo.append(i)
        elif ans == "no":
            fixed[i] = {"id": i, "class": "not_applicable", "facts": gates[r["gate"]].get("facts", []), "owner": "", "question": "",
                        "reason": f"gate '{r['gate']}' answered no"}
        else:
            q = gates.get(r["gate"], {}).get("question", r["gate"])
            fixed[i] = {"id": i, "class": "missing_fact", "facts": [], "owner": "", "question": q,
                        "reason": f"gate '{r['gate']}' unanswered"}
    return fixed, todo


def item_errors(i: str, r: dict, facts: dict) -> list:
    """What is wrong with one model answer."""
    if r["class"] not in STATUS:
        return [f"{i}: class '{r['class']}' invalid"]
    errors = [f"{i}: fact {x} does not exist" for x in r["facts"] if x not in facts]
    if r["class"] in ("applies", "not_applicable") and not r["facts"]:
        errors.append(f"{i}: {r['class']} without a cited fact")
    if r["class"] == "missing_fact" and not r["question"]:
        errors.append(f"{i}: missing_fact without a question")
    if r["class"] == "applies" and r["owner"] not in OWNERS:
        errors.append(f"{i}: applies needs an owner ({'|'.join(sorted(OWNERS))})")
    if len(r["reason"]) < 5:
        errors.append(f"{i}: {r['class']} needs a reason")
    return errors


def informative(blocks: dict) -> dict:
    """Units the library itself marks as imposing nothing (scope, definitions, authority powers): no AI needed."""
    mark = re.compile(r"^- Evidence if not code-verifiable:\s*(Ninguna\b|None\b)", re.M | re.I)
    return {i: {"id": i, "class": "informative", "facts": [], "owner": "", "question": "",
                "reason": "the library marks it as imposing nothing"} for i, b in blocks.items() if mark.search(b)}


def normalise(r: dict) -> dict:
    return {"id": r.get("id"), "class": r.get("class"), "facts": r.get("facts") or [], "owner": r.get("owner") or "",
            "reason": str(r.get("reason") or "").strip(), "question": str(r.get("question") or "").strip()}


def harvest(work: Path, facts: dict):
    """(valid answers by id, problems). Answers survive re-batching, so nothing is paid for twice."""
    store = work / "answered.json"
    kept, errors = (load(store) if store.exists() else {}), []
    for f in sorted((work / "batches").glob("*.ids.json")):
        stem = f.name.split(".")[0]
        ans, ids, seen = work / "answers" / f"{stem}.json", load(f), set()
        if not ans.exists():
            errors.append(f"batch {stem}: not answered ({len(ids)} requirements)")
            continue
        for raw in load(ans):
            r = normalise(raw if isinstance(raw, dict) else {})
            i = r["id"]
            if i not in ids:
                errors.append(f"batch {stem}: '{i}' was not asked")
                continue
            bad = [f"{i}: answered twice"] if i in seen else item_errors(i, r, facts)
            seen.add(i)
            errors += bad
            if not bad:
                kept[i] = r
    return kept, errors


def cmd_batches(work: Path):
    a, lib, facts, gates = state(work)
    bad = [g for g, v in gates.items() if v.get("answer") not in ("yes", "no", "unknown")]
    if bad:
        die(f"gates.json: answer must be yes|no|unknown ({', '.join(bad)})")
    # a "no" removes requirements without the model looking at them: it must say which fact excludes them
    uncited = [g for g, v in gates.items() if v.get("answer") == "no"
               and not (v.get("facts") and all(x in facts for x in v["facts"]))]
    if uncited:
        die(f"gates.json: a 'no' needs \"facts\": [\"H-...\"] from facts.json ({', '.join(uncited)})")
    kept, _ = harvest(work, facts)
    # replies in questions.json become new facts (numbers are only appended) and reopen the requirements that asked
    qfile = work / "questions.json"
    if qfile.exists():
        questions = load(qfile)
        for q, v in questions.items():
            if str(v.get("reply", "")).strip() and not v.get("fact"):
                v["fact"] = f"H-{len(facts) + 1:03d}"
                facts[v["fact"]] = {"section": "Respuesta del usuario", "text": f"{q} -> {v['reply'].strip()}"}
                for i in v["ids"]:
                    kept.pop(i, None)
        save(work / "facts.json", facts)
        save(qfile, questions)
    blocks = standards.raw_blocks(a["pack"])
    fixed, todo = by_gate(lib, gates)
    auto = {i: r for i, r in informative(blocks).items() if i in todo}
    todo = [i for i in todo if i not in auto and i not in kept]
    for sub in ("batches", "answers"):
        shutil.rmtree(work / sub, ignore_errors=True)
    (work / "batches").mkdir()
    save(work / "answered.json", kept)
    rules = (HERE / "prompts" / "classify.md").read_text(encoding="utf-8")
    context = "\n".join(f"{k} [{v['section']}] {v['text']}" for k, v in facts.items())
    for n in range(0, len(todo), BATCH):
        ids = todo[n:n + BATCH]
        name = f"{n // BATCH + 1:03d}"
        (work / "batches" / f"{name}.md").write_text(
            f"{rules}\n<facts>\n{context}\n</facts>\n<requirements ids=\"{'; '.join(ids)}\">\n"
            + "\n\n".join(blocks[i] for i in ids) + "\n</requirements>\n", encoding="utf-8")
        save(work / "batches" / f"{name}.ids.json", ids)
    print(f"{len(todo)} requirements for the model in {-(-len(todo) // BATCH)} batches · {len(kept)} already answered · "
          f"{len(fixed)} depend only on a gate · {len(auto)} informative (no AI)")


def parse_answer(text: str) -> list:
    m = re.search(r"\[.*\]", text, re.S)
    if not m:
        raise ValueError("no JSON list in the answer")
    return json.loads(m.group(0))


def cmd_run(work: Path, model: str, budget: float):
    claude = shutil.which("claude") or die("claude CLI not found")
    pending = [f for f in sorted((work / "batches").glob("*.md"))
               if not (work / "answers" / f"{f.stem}.json").exists()]
    total = 0.0
    for f in pending:
        # no tools and no project access: the batch file is all the model needs
        r = subprocess.run([claude, "-p", "--model", model, "--output-format", "json", "--max-budget-usd", str(budget),
                            "--tools", "", "--strict-mcp-config"], input=f.read_text(encoding="utf-8"), capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900, cwd=work)
        try:
            meta = json.loads(r.stdout)
            total += meta.get("total_cost_usd") or 0
            if meta.get("is_error"):
                raise ValueError(meta.get("result"))
            save(work / "answers" / f"{f.stem}.json", parse_answer(meta["result"]))
        except (ValueError, KeyError) as e:
            die(f"batch {f.stem} failed, stopping (spent ${total:.2f}): {str(e)[:200] or r.stderr[:200]}")
        print(f"batch {f.stem}: ok · total ${total:.2f}")


def results(work: Path):
    """All verdicts (gate-settled, informative and model) and every problem found in them."""
    a, lib, facts, gates = state(work)
    out, todo = by_gate(lib, gates)
    out.update({i: r for i, r in informative(standards.raw_blocks(a["pack"])).items() if i in todo})
    kept, errors = harvest(work, facts)
    out.update({i: r for i, r in kept.items() if i in todo})
    missing = [i for i in lib if i not in out]
    if missing:
        errors.append(f"{len(missing)} requirements without an answer (run: align.py batches): {', '.join(missing[:10])}")
    return lib, facts, out, errors


def open_questions(work: Path, out: dict) -> dict:
    """questions.json: the user writes each reply there; `batches` turns it into a fact."""
    path = work / "questions.json"
    old = load(path) if path.exists() else {}
    new = {q: v for q, v in old.items() if v.get("fact")}
    gate_qs = {v.get("question") for v in load(work / "gates.json").values()}  # those are answered in gates.json
    for r in out.values():
        if r["class"] == "missing_fact" and r["question"] not in gate_qs and r["question"] not in new:
            new[r["question"]] = {"reply": old.get(r["question"], {}).get("reply", ""), "ids": []}
        if r["class"] == "missing_fact" and r["question"] in new and not new[r["question"]].get("fact"):
            new[r["question"]]["ids"].append(r["id"])
    save(path, new)
    return new


def require_clean(work: Path):
    lib, facts, out, errors = results(work)
    if errors:
        die("answers are not valid; run: align.py check")
    return lib, facts, out


def cmd_check(work: Path):
    lib, _, out, errors = results(work)
    for e in errors[:40]:
        print(f"ERROR: {e}")
    counts = {c: sum(1 for r in out.values() if r["class"] == c) for c in STATUS}
    print(f"{len(out)}/{len(lib)} requirements · " + " · ".join(f"{k} {v}" for k, v in counts.items()))
    open_questions(work, out)
    print("VALID" if not errors else f"INVALID ({len(errors)} errors)")
    sys.exit(1 if errors else 0)


def cmd_report(work: Path):
    lib, facts, out = require_clean(work)
    lines = [f"# Aplicabilidad: {load(work / 'align.json')['pack']}", "",
             "Propuesta generada a partir del contexto del proyecto; requiere revisión humana. No es un dictamen de cumplimiento."]
    questions = {}
    for r in out.values():
        if r["question"]:
            questions.setdefault(r["question"], []).append(r["id"])
    if questions:
        lines += ["", "## Preguntas que faltan (primero las que desbloquean más)", ""]
        lines += [f"- {q} — {len(v)} requisitos: {', '.join(v[:8])}{'…' if len(v) > 8 else ''}"
                  for q, v in sorted(questions.items(), key=lambda kv: -len(kv[1]))]
    for cls, title in (("applies", "Aplican"), ("conditional", "Condicionales (se comprueba en el código)"),
                       ("missing_fact", "Falta un dato"), ("not_applicable", "No aplican"),
                       ("informative", "Informativos (no imponen nada)")):
        rows = [r for r in out.values() if r["class"] == cls]
        lines += ["", f"## {title} ({len(rows)})"]
        for r in rows:
            lines += ["", f"### {r['id']}" + (f" · {r['owner']}" if r["owner"] else ""), f"> {lib[r['id']]['text']}", ""]
            if r["reason"]:
                lines.append(r["reason"])
            lines += [f"- {x} ({facts[x]['section']}): “{facts[x]['text']}”" for x in r["facts"]]
    (work / "applicability.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"written {work / 'applicability.md'}")


def rows_for_profile(lib, out, facts):
    rows = []
    for i in lib:
        r = out[i]
        reason = r["question"] if r["class"] == "missing_fact" else r["reason"]
        if r["facts"]:  # fact numbers mean nothing inside the project: name the context sections
            reason = f"{reason} (contexto: {'; '.join(dict.fromkeys(facts[x]['section'] for x in r['facts'][:4]))})"
        rows.append({"id": i, "status": STATUS[r["class"]], "owner": r["owner"], "reason": reason})
    return rows


def cmd_profile(work: Path, project: Path):
    lib, facts, out = require_clean(work)
    pack, gates_file = load(work / "align.json")["pack"], load(work / "gates.json")
    gates = [g for g, v in gates_file.items() if v["answer"] != "no"]
    draft = work / f"{pack}-profile.draft.md"
    standards.write_profile(draft, pack, project.resolve(), gates, rows_for_profile(lib, out, facts), lib, "Standar_align draft")
    with tempfile.TemporaryDirectory() as d:  # the kit's own validator, without touching the project
        root = Path(d)
        target = root / standards.rel_profile(pack)
        target.parent.mkdir(parents=True)
        shutil.copyfile(draft, target)
        ctx = project / ".devsecops" / "PROJECT_CONTEXT.md"
        if ctx.exists():
            shutil.copyfile(ctx, root / ".devsecops" / "PROJECT_CONTEXT.md")
        errors, _, _ = standards.validate(pack, root)
    for e in errors[:20]:
        print(f"ERROR: {e}")
    print(f"draft: {draft}\n{'VALID' if not errors else 'INVALID'} · not approved. Review it, then copy it to "
          f"{standards.rel_profile(pack).as_posix()} in the project and approve it with the kit.")


def cmd_compare(work: Path, profile: Path):
    lib, _, out = require_clean(work)
    old = {r["id"]: r for r in standards.read_profile(profile)["rows"]}
    diff = []
    for i in lib:
        if i in old and (STATUS[out[i]["class"]] == "not_applicable") != (old[i]["status"] == "not_applicable"):
            diff.append(f"{i}: here {out[i]['class']} · profile {old[i]['status']} — {old[i]['reason'][:80]}")
    print("\n".join(diff) or "no apply / not-apply disagreements")
    print(f"{len(diff)} disagreements")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["pack", "init", "batches", "run", "check", "report", "profile", "compare"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--prefix", default="")
    ap.add_argument("--gate", action="append", default=[])
    ap.add_argument("--context")
    ap.add_argument("--project")
    ap.add_argument("--profile")
    ap.add_argument("--model", default="sonnet")
    ap.add_argument("--budget", type=float, default=1.0, help="US$ cap per batch")
    a = ap.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    need = {"pack": 2, "init": 2}.get(a.command, 1)
    if len(a.args) != need:
        die(f"{a.command} takes {need} argument(s); see --help")
    work = Path(a.args[0])
    if a.command == "pack":
        if not a.prefix:
            die("--prefix required")
        cmd_pack(work, a.args[1], a.prefix, a.gate)
    elif a.command == "init":
        cmd_init(work, a.args[1], Path(a.context or die("--context required")))
    elif a.command == "run":
        cmd_run(work, a.model, a.budget)
    elif a.command == "profile":
        cmd_profile(work, Path(a.project or die("--project required")))
    elif a.command == "compare":
        cmd_compare(work, Path(a.profile or die("--profile required")))
    else:
        {"batches": cmd_batches, "check": cmd_check, "report": cmd_report}[a.command](work)


if __name__ == "__main__":
    main()
