#!/usr/bin/env python3
"""Cross the requirements of several standards into single controls, without losing any of them.

  cross.py plan  --library <dir> [--library <dir>...] --work <dir>   # batches by topic, no AI
  align.py run <dir>                                          # PAID: the model proposes the crossing
  cross.py review --work <dir>                                       # batches for a second model
  align.py run <dir>/review                                   # PAID: it lists obligations left out
  cross.py build --work <dir>                                        # validate, write cross.json and CRUCE.md
  cross.py verdicts <cross.json> <verdicts.json>                     # {check id: pass|fail|unknown} -> per requirement

Feed it the libraries (or the aligned subset of them). A requirement passes only if every check that cites it passes, so
a partial overlap cannot make both pass. The original texts are copied by the script into CRUCE.md, never rewritten.
"""
import argparse
import collections
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# first match wins; Spanish and English because laws and standards are written in different languages
TOPICS = {
    "sesiones": r"sesi[oó]n|session|cookie|logout|inactivity",
    "autenticacion": r"autentic|authentic|contrase|password|\bmfa\b|biometr|credential",
    "autorizacion": r"autoriza|authoriz|control de acceso|access control|privileg|segregaci|\broles?\b",
    "criptografia": r"cifr|encrypt|criptogr|cryptogr|\bhash|\bkeys?\b|\btls\b|certificad|random",
    "registros": r"bit[aá]cora|\blogs?\b|logging|auditor|audit trail|trazabil",
    "datos-personales": r"datos personales|personal data|titular|consentimiento|privacidad|retenci|sensitive data",
    "entradas": r"inyecci|injection|input|validaci[oó]n|sanitiz|encod|upload|deserializ",
    "incidentes-continuidad": r"incidente|incident|continuidad|respaldo|backup|recuperaci|disponibilidad",
    "lavado-reportes": r"lavado|uafe|inusual|sospechos|debida diligencia|transacci",
    "terceros": r"tercer|proveedor|third.?part|vendor|contrat",
    "cambios-despliegue": r"cambio|change|despliegue|deploy|release|versi[oó]n|dependenc|component",
}
BUDGET = 40000  # characters of requirement text per batch


def die(msg: str):
    sys.exit(f"error: {msg}")


def load(libraries: list) -> dict:
    """'STANDARD:id' -> literal text. Understands '### [TAG] id' blocks and ASVS-style '- **7.1.1** [L2] text' lines."""
    out = {}
    for lib in libraries:
        for f in sorted(Path(lib).rglob("*.md")):
            if f.name in ("MAPA.md", "index.md"):
                continue
            text = f.read_text(encoding="utf-8")
            found = []
            for part in re.split(r"(?m)^(?=### \[)", text)[1:]:
                head = re.match(r"### \[([^\]]+)\] (.+)", part)
                # fenced block, or everything up to the next field: requirements often continue with a list
                m = (re.search(r"(?ms)^- Requirement:\s*\n```[a-z]*\n(.*?)\n```", part)
                     or re.search(r"(?ms)^- Requirement:[ \t]*(.*?)(?=^- (?:Test requirements|Guidance|Source)|^Derived:|^## |\Z)", part))
                # "[Standard] ID" is the template in the library instructions, not a requirement
                if head and m and m.group(1).strip() and head.group(1) != "Standard":
                    found.append((head.group(1), head.group(2).strip().strip("[]"), m.group(1).strip()))
            if not found:
                found = [(Path(lib).name, rid, body) for rid, body in
                         re.findall(r"(?m)^- \*\*([\d.]+)\*\* ((?:\[L\d\] )?.+)$", text)]
            for tag, rid, body in found:
                key = f"{tag}:{rid}"
                if key in out:
                    die(f"id repeated: {key} ({f})")
                out[key] = body
    return out


def applicable(reqs: dict, library: str, project: Path) -> dict:
    """Keep only what the project's profile marks applicable or conditional, so the strictest value comes from a
    requirement that actually applies. The profile is named after the library folder (ASVS: asvs-profile.md)."""
    folder = Path(library).name
    asvs_like = all(re.fullmatch(r"\d+(\.\d+){2}", k.partition(":")[2]) for k in reqs)
    profile = project / ".devsecops" / "requirements" / f"{'asvs' if asvs_like else folder}-profile.md"
    if not profile.exists():
        die(f"no {profile.name} in the project for library {folder} (align it first, or name the folder like the pack)")
    rows = [[c.strip() for c in line.strip().strip("|").split("|")]
            for line in profile.read_text(encoding="utf-8").splitlines() if line.lstrip().startswith("|")]
    keep = {r[0] for r in rows if any(c in ("applicable", "conditional") for c in r[1:4])}
    return {k: v for k, v in reqs.items() if k.partition(":")[2] in keep}


def topic_of(text: str) -> str:
    return next((name for name, rx in TOPICS.items() if re.search(rx, text, re.I)), "otros")


def chunks(keys: list, reqs: dict) -> list:
    """Every batch gets a share of each standard: a batch with a single standard has nothing to cross."""
    by = collections.defaultdict(list)
    for k in keys:
        by[k.split(":")[0]].append(k)
    mixed = [k for _, k in sorted((i / len(v), k) for v in by.values() for i, k in enumerate(v))]
    count = sum(len(reqs[k]) for k in keys) // BUDGET + 1
    size = -(-len(mixed) // count)
    return [mixed[i:i + size] for i in range(0, len(mixed), size)]


def cmd_review(work: Path):
    """Second model, blind to the first one's reasoning: which obligations did the checks leave out?"""
    reqs = json.loads((work / "requirements.json").read_text(encoding="utf-8"))
    controls, _, errors = merge(reqs, read_batches(work))
    if errors:
        die("fix the first pass before reviewing:\n" + "\n".join(errors[:20]))
    rules = (HERE / "prompts" / "cross_review.md").read_text(encoding="utf-8")
    out = work / "review"
    if (out / "batches").exists():
        die(f"{out} already exists")
    (out / "batches").mkdir(parents=True)
    groups, size = [[]], 0
    for c in controls:
        sources = list(dict.fromkeys(s for k in c["checks"] for s in k["sources"]))
        if len(sources) == 1 and c["title"] == sources[0]:
            continue  # untouched: its only check is the full text
        body = f"\n## {c['id']} {c['title']}\nExigencia: {c['requirement']}\n" + "".join(
            f"- {k['text']} [{', '.join(k['sources'])}]\n" for k in c["checks"])
        body += "".join(f"[{s}]\n{reqs[s]}\n" for s in sources)
        if size + len(body) > BUDGET and groups[-1]:
            groups.append([])
            size = 0
        groups[-1].append((c["id"], body))
        size += len(body)
    for n, group in enumerate((g for g in groups if g), 1):
        (out / "batches" / f"{n:03d}.md").write_text(f"{rules}\n<controls>{''.join(b for _, b in group)}</controls>\n",
                                                     encoding="utf-8")
        (out / "batches" / f"{n:03d}.ids.json").write_text(json.dumps([i for i, _ in group]), encoding="utf-8")
    print(f"{sum(map(len, groups))} controls to review -> {out}; next: align.py run {out}  (PAID), then build")


def add_missing(controls: list, findings: list) -> list:
    """findings: [{control, source, text}] from the reviewer become extra checks. Returns errors."""
    errors, by = [], {c["id"]: c for c in controls}
    for x in findings:
        c = by.get(x.get("control")) if isinstance(x, dict) else None
        cited = {s for k in c["checks"] for s in k["sources"]} if c else set()
        if not c or x.get("source") not in cited or not str(x.get("text") or "").strip():
            errors.append(f"review: bad finding {x}")
            continue
        c["requirement"] += " Además: " + " ".join(x["text"].split())
        c["checks"].append({"id": f"{c['id']}.{len(c['checks']) + 1}", "text": " ".join(x["text"].split()),
                            "sources": [x["source"]]})
    return errors


def read_batches(work: Path) -> list:
    batches, missing = [], []
    for f in sorted((work / "batches").glob("*.ids.json")):
        ans = work / "answers" / f"{f.name.split('.')[0]}.json"
        if ans.exists():
            batches.append((json.loads(f.read_text(encoding="utf-8")), json.loads(ans.read_text(encoding="utf-8-sig"))))
        else:
            missing.append(ans.stem)
    if missing:
        die(f"not answered in {work}: {', '.join(missing[:20])}")
    return batches


def cmd_plan(libraries: list, work: Path, project: Path = None):
    reqs = load(libraries)
    if project:
        total = len(reqs)
        reqs = {k: v for lib in libraries for k, v in applicable(load([lib]), lib, project).items()}
        print(f"{len(reqs)} of {total} requirements apply to this project")
    if not reqs:
        die("no requirements found")
    if (work / "batches").exists():
        die(f"{work} already has batches; choose another folder")
    (work / "batches").mkdir(parents=True)
    groups = collections.defaultdict(list)
    for key, text in reqs.items():
        groups[topic_of(text)].append(key)
    rules = (HERE / "prompts" / "cross.md").read_text(encoding="utf-8")
    n = 0
    for topic, keys in sorted(groups.items()):
        for ids in chunks(keys, reqs):
            n += 1
            body = "".join(f"\n[{k}]\n{reqs[k]}\n" for k in ids)
            (work / "batches" / f"{n:03d}.md").write_text(f"{rules}\nTema: {topic}\n<requirements>{body}</requirements>\n",
                                                          encoding="utf-8")
            (work / "batches" / f"{n:03d}.ids.json").write_text(json.dumps(ids), encoding="utf-8")
    (work / "requirements.json").write_text(json.dumps(reqs, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(reqs)} requirements -> {n} batches: " + ", ".join(f"{t} {len(k)}" for t, k in sorted(groups.items())))


def merge(reqs: dict, batches: list) -> tuple:
    """batches: [(asked ids, answer)]. Returns (controls, conflicts, errors). Nothing may be lost or invented."""
    controls, conflicts, errors, seen = [], [], [], set()
    for n, (asked, answer) in enumerate(batches, 1):
        if not isinstance(answer, list) or not all(isinstance(x, dict) for x in answer):
            errors.append(f"batch {n}: the answer is not a list of objects")
            continue
        for x in answer:
            if "conflict" in x:
                conflicts.append({"sources": x["conflict"], "why": " ".join(str(x.get("why") or "").split())})
        for c in (x for x in answer if "conflict" not in x):
            checks = [k for k in c.get("checks", []) if isinstance(k, dict)]
            if not checks:
                errors.append(f"batch {n}: control without checks: {c.get('title')}")
                continue
            cid = f"CTL-{len(controls) + 1:04d}"
            out = []
            for k in checks:
                src = list(k.get("sources") or [])
                bad = [s for s in src if s not in asked]
                if not src or bad or not str(k.get("text") or "").strip():
                    errors.append(f"batch {n}: check without valid sources in '{c.get('title')}': {bad or src}")
                    continue
                out.append({"id": f"{cid}.{len(out) + 1}", "text": " ".join(k["text"].split()), "sources": src})
                seen.update(src)
            strictest = " ".join(str(c.get("requirement") or "").split())
            if not strictest and len({s for k in out for s in k["sources"]}) > 1:
                errors.append(f"batch {n}: '{c.get('title')}' joins requirements but has no strictest 'requirement'")
            controls.append({"id": cid, "title": " ".join(str(c.get("title") or "").split()),
                             "requirement": strictest or " ".join(k["text"] for k in out), "checks": out})
    # whatever the model did not cross stays as its own control, checked against its full text
    for key, text in reqs.items():
        if key not in seen:
            cid = f"CTL-{len(controls) + 1:04d}"
            controls.append({"id": cid, "title": key, "requirement": " ".join(text.split()), "checks": [
                {"id": f"{cid}.1", "text": " ".join(text.split()), "sources": [key]}]})
    return controls, conflicts, errors


def cmd_build(work: Path, unreviewed: bool, project: Path = None):
    reqs = json.loads((work / "requirements.json").read_text(encoding="utf-8"))
    controls, conflicts, errors = merge(reqs, read_batches(work))
    if not unreviewed:
        if not (work / "review" / "batches").exists():
            die("not reviewed yet: run `cross.py review`, then align.py run on work/review (or pass --unreviewed)")
        for _, findings in read_batches(work / "review"):
            errors += add_missing(controls, findings)
    if errors:
        die("nothing written:\n" + "\n".join(errors[:20]))
    (work / "cross.json").write_text(json.dumps({"controls": controls, "conflicts": conflicts, "texts": reqs},
                                                ensure_ascii=False, indent=1), encoding="utf-8")
    md = ["# CRUCE de requisitos", "",
          f"{len(reqs)} requisitos -> {len(controls)} controles. Un requisito cumple solo si pasan todos sus controles.", ""]
    for c in controls:
        md += [f"## {c['id']} {c['title']}", "", f"**Exigencia a cumplir (la más segura):** {c['requirement']}", ""]
        md += [f"- {k['id']} {k['text']}  [{', '.join(k['sources'])}]" for k in c["checks"]]
        md += ["", "Textos originales:"]
        for s in dict.fromkeys(s for k in c["checks"] for s in k["sources"]):
            md += ["", f"**{s}**", "```text", reqs[s].replace("```", "'''"), "```"]
        md.append("")
    if conflicts:
        md += ["## Contradicciones para decidir (no se fusionan)", ""]
        md += [f"- {x['sources']}: {x['why']}" for x in conflicts]
    (work / "CRUCE.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    multi = sum(1 for c in controls if len({s.split(':')[0] for k in c["checks"] for s in k["sources"]}) > 1)
    print(f"{len(reqs)} requirements -> {len(controls)} controls ({multi} join two or more standards), "
          f"{len(conflicts)} conflicts -> {work / 'CRUCE.md'}")
    if project:  # the kit reads <project>/.devsecops/standards/cross.json by itself
        dest = project / ".devsecops" / "standards"
        dest.mkdir(parents=True, exist_ok=True)
        (dest / ".gitignore").write_text("*\n", encoding="utf-8")  # quotes licensed text
        for name in ("cross.json", "CRUCE.md"):
            shutil.copyfile(work / name, dest / name)
        print(f"installed for the kit -> {dest}")


def per_requirement(cross: dict, verdicts: dict) -> dict:
    found = collections.defaultdict(list)
    for c in cross["controls"]:
        for k in c["checks"]:
            for s in k["sources"]:
                found[s].append(verdicts.get(k["id"], "unknown"))
    return {s: "fail" if "fail" in v else "unknown" if set(v) != {"pass"} else "pass" for s, v in found.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--library", action="append", required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--project", type=Path, help="cross only what its profiles mark applicable or conditional")
    sub.add_parser("review").add_argument("--work", type=Path, required=True)
    p = sub.add_parser("build")
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--project", type=Path, help="also install the result for the kit in this project")
    p.add_argument("--unreviewed", action="store_true", help="skip the second-model review")
    p = sub.add_parser("verdicts")
    p.add_argument("cross", type=Path)
    p.add_argument("verdicts", type=Path)
    a = ap.parse_args()
    if a.cmd == "plan":
        cmd_plan(a.library, a.work, a.project)
    elif a.cmd == "build":
        cmd_build(a.work, a.unreviewed, a.project)
    elif a.cmd == "review":
        cmd_review(a.work)
    else:
        read = lambda f: json.loads(f.read_text(encoding="utf-8-sig"))
        print(json.dumps(per_requirement(read(a.cross), read(a.verdicts)), indent=1))


if __name__ == "__main__":
    main()
