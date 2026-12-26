#!/usr/bin/env python3
"""Standar_align, step 1: PDF -> coverage map + requirement library, reusable by any project.

  convert.py build <pdf> <library_dir> --tag BCE-008 [--unit article|REGEX] [--cite "..."]   no AI
  convert.py enrich <library_dir> <work>          batches asking only: verifiable in code? what evidence?
  python align.py run <work>                      PAID, once per library
  convert.py apply <work> <library_dir>           write those answers into the library
Then: align.py pack <library_dir> <pack-id> --prefix <TAG>, review, seal.

  convert.py detect <pdf>                         which --unit fits this document
  convert.py lines <pdf> <work>                   irregular format: request for a model that returns line ranges only
  convert.py cut <pdf> <map.json> <library_dir> --tag X        cut by those ranges; every line must be accounted for
  convert.py list                                 libraries in ./libraries
  convert.py verify <pdf> <library_dir>           agent-written library (irregular formats): text must be literal

The text is cut by the script, never rewritten by a model. MAPA.md accounts for every source line.
"""
import argparse
import collections
import hashlib
import json
import re
import shutil
import subprocess
import sys
import unicodedata
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BATCH = 20

ARTICLE = re.compile(r"^\s*(?:A\s?r\s?t\s?\.|Ar\.|Art[íi]culo|ART[ÍI]CULO)\s*(\d+(?:\.\d+)?)\s*[\.\-:–—­]")
HEADING = re.compile(r"^\s*(LIBRO|T[IÍ]TULO|CAP[IÍ]TULO|SECCI[OÓ]N|PAR[AÁ]GRAFO|ANEXO)\b\s*[\wÁÉÍÓÚ]*\s*[\.\-:–]?.{0,90}$")
DGROUP = re.compile(r"^\s*DISPOSICI(?:ONES|[OÓ]N)\s+(GENERAL|TRANSITORIA|REFORMATORIA|DEROGATORIA|FINAL)(?:ES|S)?\s*[\.:]?\s*$")
ORDINAL = re.compile(r"^\s*(PRIMERA|SEGUNDA|TERCERA|CUARTA|QUINTA|SEXTA|S[EÉ]PTIMA|OCTAVA|NOVENA|D[EÉ]CIMA(?:\s+[A-ZÁÉÍÓÚ]+)?|"
                     r"UND[EÉ]CIMA|DUOD[EÉ]CIMA|[ÚU]NICA)\s*[\.\-:–­]", re.I)
GLUED = re.compile(r"(?<=[\.\)])\s*(?=Art\.\s*\d+\.\s*[\-­])")  # "...ocasionados.Art. 158.-" on one line
# a disposition written on one line with its own text: "DISPOSICIÓN FINAL. - La presente..."
DINLINE = re.compile(r"^\s*DISPOSICI[OÓ]N\s+(GENERAL|TRANSITORIA|REFORMATORIA|DEROGATORIA|FINAL)(\s+[A-ZÁÉÍÓÚ]+)?\s*\.\s*[\-–—­]")
# chapter headings in mixed case ("Capítulo II"): only when the line is nothing but the number
BARE = re.compile(r"^\s*(Libro|T[ií]tulo|Cap[ií]tulo|Secci[oó]n)\s+([IVXL]+|\d+[a-zº°]?|[UÚ]nic[oa]|Primer[oa]|Segund[oa])\s*$", re.I)
TITLE = re.compile(r"^\s*A?\s?[Rr]?\s?t?[^\d\n]{0,8}[\d\.]+\s*[\.\-–—­]+\s*([^\.\n]{4,90}(?:\n[^\.\n]{1,60})?)\.\s*[\-–—­]")
# articles inserted by a reform and left without number: "Art. (...)", "Art. ..."
UNNUMBERED = re.compile(r"^\s*(Art\.|Art[ií]culo)\s*(\((\.{2,}|…|innumerado)\)|\.{3}|…)", re.I)
TOC = re.compile(r"(\.\s?){5,}\s*\d*\s*$")


def die(msg):
    sys.exit(f"convert: {msg}")


def pdf_pages(pdf: Path, mode: str = "-layout") -> list:
    exe = shutil.which("pdftotext") or shutil.which("pdftotext", path="C:/Program Files/Git/mingw64/bin")
    if not exe:
        die("pdftotext not found (it ships with Git for Windows, or install poppler)")
    with tempfile.TemporaryDirectory() as d:  # accented file names break some pdftotext builds
        src, out = Path(d) / "in.pdf", Path(d) / "out.txt"
        shutil.copyfile(pdf, src)
        r = subprocess.run([exe, mode, "-enc", "UTF-8", str(src), str(out)], capture_output=True)
        if r.returncode or not out.exists():
            die(f"pdftotext failed: {r.stderr.decode(errors='replace')[:200]}")
        return out.read_text(encoding="utf-8", errors="replace").rstrip("\f").split("\f")


def clean(pages: list):
    """(page, line) pairs without page headers/footers and table-of-contents lines, plus what was removed."""
    norm = lambda s: re.sub(r"\d+", "#", " ".join(s.split()))
    edges = collections.Counter()
    for p in pages:
        lines = [x for x in p.split("\n") if x.strip()]
        edges.update({norm(x) for x in lines[:3] + lines[-3:]})
    repeated = {k for k, v in edges.items() if len(pages) >= 4 and v > len(pages) * 0.5}
    kept, removed = [], collections.Counter()
    for n, p in enumerate(pages, 1):
        for line in p.split("\n"):
            if not line.strip():
                kept.append((n, ""))
            elif norm(line) in repeated and not ARTICLE.match(line):
                removed["header/footer: " + norm(line)[:90]] += 1
            elif TOC.search(line):
                removed["table of contents"] += 1
            else:
                kept += [(n, part.rstrip()) for part in GLUED.split(line) if part.strip()]
    return kept, removed


def nested(heading: str, chapter: str) -> tuple:
    """(section name, current chapter): a "Sección I" belongs to the chapter above it."""
    if re.match(r"(?i)\s*(secci|par[aá]g)", heading):
        return (f"{chapter} / {heading}" if chapter else heading), chapter
    return heading, heading


def split(lines: list, unit: str):
    """Cut into units. Article numbers must advance by 1..3: quoted articles of other laws stay inside their unit."""
    rx = ARTICLE if unit == "article" else re.compile(unit)
    units, preamble, headings, skipped = [], [], [], []
    cur, last, group, section, seen = None, None, None, "", collections.Counter()

    def open_unit(uid, page):
        nonlocal cur
        seen[uid] += 1
        if seen[uid] > 1:
            uid = f"{uid} ({seen[uid]})"
        cur = {"id": uid, "page": page, "end": page, "section": section, "lines": [], "pages": []}
        units.append(cur)

    chapter = ""
    bare = None  # heading still waiting for its name, which comes on the next line in capitals
    for page, line in lines:
        s = line.strip()
        if unit == "article" and s:
            if BARE.match(line):
                (section, chapter), cur, bare, group = nested(s, chapter), None, s, None
                headings.append((page, s))
                continue
            if bare and s == s.upper() and len(s) < 90 and not rx.match(line):
                section = f"{section} - {s}"
                if not re.match(r"(?i)secci|par", bare):
                    chapter = section
                headings.append((page, s))
                bare = None
                continue
            bare = None
        g = DGROUP.match(line) if unit == "article" else None
        m = rx.match(line)
        inline = DINLINE.match(line) if unit == "article" else None
        if inline:
            group = inline.group(1).title()
            open_unit(f"Disposición {group} {(inline.group(2) or '').strip().title()}".strip(), page)
        elif g:
            group, section, cur = g.group(1).title(), s, None
            headings.append((page, s))
            continue
        if unit == "article" and HEADING.match(line) and not m:
            (section, chapter), cur = nested(s, chapter), None
            headings.append((page, s))
            continue
        # "Única" after other ordinals of the same block is quoted text of a reform, not a new disposition
        if unit == "article" and UNNUMBERED.match(line) and not group and last is not None:
            open_unit(f"Art. {int(last)} innumerado", page)  # a repeat gets "(2)"
        sole = ORDINAL.match(line) and ORDINAL.match(line).group(1).upper() in ("ÚNICA", "UNICA")
        if group and ORDINAL.match(line) and not (sole and any(u["id"].startswith(f"Disposición {group} ") for u in units)):
            open_unit(f"Disposición {group} {ORDINAL.match(line).group(1).title()}", page)
        elif m and unit == "article":
            n = float(m.group(1))
            # inside the final dispositions only the very next number resumes the articles (the rest are quotes)
            if (last is None and n == 1) or (last is not None and last < n <= last + (1 if group else 3)):
                last, group = n, None
                open_unit(f"Art. {m.group(1)}", page)
            elif n == 1 and group and last > 10:  # several laws in one file: numbering restarts after the dispositions
                last, group = n, None
                open_unit(f"Art. {m.group(1)}", page)
            else:
                skipped.append((page, s[:90]))
        elif m and unit != "article" and not seen[m.group(1)]:
            open_unit(m.group(1), page)
        # "DISPOSICIÓN FINAL" followed by plain text, with no ordinal
        if cur is None and s and group in ("Final", "Derogatoria") and not g:
            open_unit(f"Disposición {group}", page)
        if cur is None:
            if s:
                preamble.append((page, s))
        else:
            cur["lines"].append(line)
            cur["pages"].append(page)
            if s:
                cur["end"] = page
    return units, preamble, headings, skipped


def cmd_lines(pdf: Path, work: Path):
    """Irregular formats: number every line so that a model only has to say where each unit starts and ends."""
    lines, _ = clean(pdf_pages(pdf, "-raw"))
    work.mkdir(parents=True, exist_ok=True)
    text = "\n".join(f"{n}|p{page}| {x}" for n, (page, x) in enumerate(lines, 1) if x.strip())
    rules = (HERE / "prompts" / "coverage_map.md").read_text(encoding="utf-8")
    fmt = (HERE / "prompts" / "line_map.md").read_text(encoding="utf-8")
    (work / "request.md").write_text(f"{rules}\n{fmt}\n<document>\n{text}\n</document>\n", encoding="utf-8")
    print(f"{len(text) // 4} tokens approx. in {work / 'request.md'}; save the model's JSON as {work / 'map.json'}, then: cut")


def cmd_cut(pdf: Path, map_file: Path, out: Path, tag: str, cite: str):
    if out.exists() and any(out.glob("*.md")):
        die(f"{out} already has a library; choose another folder")
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{1,30}", tag):
        die("--tag: capitals, digits and '-'")
    pages = pdf_pages(pdf, "-raw")
    lines, removed = clean(pages)
    try:
        data = json.loads(map_file.read_text(encoding="utf-8-sig"))
    except ValueError as e:
        die(f"{map_file} is not valid JSON: {e}")
    owner, units, errors, ids = {}, [], [], collections.Counter()
    preamble = []
    for kind in ("units", "excluded"):
        for u in data.get(kind, []):
            a, b = u.get("start"), u.get("end")
            if not (isinstance(a, int) and isinstance(b, int) and 1 <= a <= b <= len(lines)):
                errors.append(f"{u.get('id') or kind}: bad range {a}-{b}")
                continue
            taken = [n for n in range(a, b + 1) if n in owner]
            if taken:
                errors.append(f"{u.get('id') or kind}: line {taken[0]} already in {owner[taken[0]]}")
            owner.update({n: u.get("id") or "excluded" for n in range(a, b + 1)})
            if kind == "units":
                ids[str(u.get("id"))] += 1
                units.append({"id": str(u.get("id")), "page": lines[a - 1][0], "end": lines[b - 1][0],
                              "section": str(u.get("section") or ""), "lines": [x for _, x in lines[a - 1:b]]})
            else:
                preamble += [(page, f"[{u.get('reason') or 'sin motivo'}] {x.strip()}") for page, x in lines[a - 1:b]
                             if x.strip()]
    errors += [f"id '{i}' used {c} times" for i, c in ids.items() if c > 1]
    loose = [n for n, (_, x) in enumerate(lines, 1) if x.strip() and n not in owner]
    if loose:
        errors.append(f"{len(loose)} lines neither in a unit nor excluded, first: {loose[:8]}")
    if errors or not units:
        die("map rejected:\n" + "\n".join(errors[:20] or ["no units"]))
    write_library(pdf, out, tag, cite, lines, units, preamble, [], [], removed, [], len(pages), 1, len(pages))


def cmd_detect(pdf: Path):
    """Which way to convert this document: standards and laws do not share a format."""
    pages = pdf_pages(pdf)
    blank = sum(1 for p in pages if len(p.strip()) < 40)
    if blank > len(pages) / 2:
        print(f"{blank} of {len(pages)} pages have no text: scanned document, run OCR first")
        return
    lines, _ = clean(pages)
    for name in ("article",):
        units, preamble, _, _ = split(lines, name)
        total = sum(1 for _, x in lines if x.strip()) or 1
        print(f"--unit {name}: {len(units)} units, {len(preamble) * 100 // total}% of lines outside")
    print("Tables need `lines`/`cut`. Few units or much outside: give --unit your own regex, or use prompts/coverage_map.md + an agent, then `verify`.")


def cmd_verify(pdf: Path, library: Path):
    """For libraries written by an agent (any format): every requirement must be literal text of the PDF."""
    squash = lambda s: re.sub(r"[\s\xad\-]+", "", s)
    sources = [squash(" ".join(x for _, x in clean(pdf_pages(pdf, m))[0])) for m in ("-layout", "-raw")]
    bad, seen, n = [], collections.Counter(), 0
    for f in sorted(library.rglob("*.md")):
        for part in re.split(r"(?m)^(?=### \[)", f.read_text(encoding="utf-8"))[1:]:
            uid = part.split("\n", 1)[0].split("] ", 1)[-1].strip()
            seen[uid] += 1
            n += 1
            m = (re.search(r"(?ms)^- Requirement:\s*\n```[a-z]*\n(.*?)\n```", part)
                 or re.search(r"(?m)^- Requirement:\s*(.+)$", part))
            if not m or not any(squash(m.group(1)) in s for s in sources):
                bad.append(f"{uid}: requirement text is not literal in the PDF ({f.name})")
    bad += [f"{i}: id used {c} times" for i, c in seen.items() if c > 1]
    for b in bad[:30]:
        print(f"ERROR: {b}")
    print(f"{n} units · " + ("all literal" if not bad and n else f"{len(bad)} problems"))
    if bad or not n:
        sys.exit(1)


def cmd_build(pdf: Path, out: Path, tag: str, unit: str, cite: str, span: str = "",
              long_numerals: bool = False):
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{1,30}", tag):
        die("--tag: capitals, digits and '-'")
    if out.exists() and any(out.glob("*.md")):
        die(f"{out} already has a library; choose another folder")
    pages = pdf_pages(pdf)
    first, last = map(int, span.split("-")) if span else (1, len(pages))
    blank = [i for i, p in enumerate(pages, 1) if len(p.strip()) < 40 and first <= i <= last]
    if len(blank) > (last - first + 1) / 2:
        die(f"{len(blank)} of {len(pages)} pages have no text: scanned document, run OCR first")
    lines, removed = clean(pages)
    lines = [(n, x) for n, x in lines if first <= n <= last]
    units, preamble, headings, skipped = split(lines, unit)
    if long_numerals:
        units = numbered_parts(units)
    if not units:
        die("no units found: try --unit with a regex whose group 1 is the id, or use prompts/coverage_map.md")
    write_library(pdf, out, tag, cite, lines, units, preamble, headings, skipped, removed, blank, len(pages), first, last)


def numbered_parts(units: list, longer_than: int = 25) -> list:
    """A long article with numerals 1..n becomes heading + one unit per numeral: one verdict per obligation."""
    out = []
    for u in units:
        cuts, expected = [], 1
        for k, line in enumerate(u["lines"][1:], 1):
            if re.match(rf"^\s*{expected}\.\s+\S", line):
                cuts.append(k)
                expected += 1
        if len(cuts) < 2 or sum(1 for x in u["lines"] if x.strip()) <= longer_than:
            out.append(u)
            continue
        def part(uid, a, b):
            pages = u.get("pages") or [u["page"]] * len(u["lines"])
            seen = [p for p, x in zip(pages[a:b], u["lines"][a:b]) if x.strip()] or pages[a:b]
            return {**u, "id": uid, "lines": u["lines"][a:b], "pages": pages[a:b], "page": seen[0], "end": seen[-1]}
        out.append(part(f"{u['id']} (encabezado)", 0, cuts[0]))
        for n, (a, b) in enumerate(zip(cuts, cuts[1:] + [len(u["lines"])]), 1):
            out.append(part(f"{u['id']} num. {n}", a, b))
    return out


def write_library(pdf, out, tag, cite, lines, units, preamble, headings, skipped, removed, blank, npages, first, last):
    total = sum(1 for _, x in lines if x.strip())
    inside = sum(1 for u in units for x in u["lines"] if x.strip())
    assert inside + len(preamble) + len(headings) == total, "internal error: lines lost"
    out.mkdir(parents=True, exist_ok=True)
    files = collections.OrderedDict()
    for u in units:
        files.setdefault(u["section"], []).append(u)
    mapping = [f"# MAPA DE COBERTURA — {tag}", "",
               f"Fuente: {pdf.name} · {npages} páginas · convertidas {first}-{last} · sha256 {hashlib.sha256(pdf.read_bytes()).hexdigest()}",
               f"Líneas: {total} = {inside} en {len(units)} unidades + {len(headings)} títulos + {len(preamble)} antes o entre unidades", ""]
    article = any(u["id"].startswith("Art. ") for u in units)
    dispositions = [s for s in files if s.upper().startswith("DISPOSICI")]
    if len(dispositions) > 1:  # one file for all of them, as in the hand-made libraries
        files["DISPOSICIONES"] = [u for s in dispositions for u in files.pop(s)]
    for k, (section, group) in enumerate(files.items(), 1):
        name = f"{tag}-{k:02d}-{slug(section)}.md"
        mapping += [f"## {section or 'Sin sección'}  ({name})", ""]
        body = [f"# {tag} {section}".strip(), "", f"- Standard: {tag}", f"- Module: {section or 'sin sección'}",
                f"- Source units: {group[0]['id']} - {group[-1]['id']}", ""]
        for u in group:
            text = "\n".join(u["lines"]).strip("\n")
            first = " ".join(text.split())[:100]
            pp = f"p. {u['page']}" + (f"-{u['end']}" if u["end"] != u["page"] else "")
            mapping.append(f"- {u['id']} · {pp} · {first}")
            title = TITLE.match(text)
            body += [f"### [{tag}] {u['id']}", f"- Module: {section or 'sin sección'}"]
            if title:
                body.append(f"- Control Objective: {u['id']} - {' '.join(title.group(1).split())}")
            body += ["- Requirement:", "```text", text.replace("```", "'''"), "```",
                     *(["- Test requirements: none in source", "- Guidance/notes: none in source"] if article else []),
                     f"- Source: {cite or pdf.name}, {pp} (PDF)", ""]
        mapping.append("")
        (out / name).write_text("\n".join(body), encoding="utf-8")
    for title, rows in (("Fuera de las unidades (revisar: portada, considerandos, firmas, anexos)",
                         [f"p. {p}: {s[:110]}" for p, s in preamble]),
                        ("Parecían inicio de artículo y no se tomaron (citas, o numeración que reinicia: revisar; con --pages se separan)",
                         [f"p. {p}: {s}" for p, s in skipped]),
                        ("Líneas quitadas", [f"{n}× {k}" for k, n in removed.items()]),
                        ("Páginas sin texto", [f"p. {p}" for p in blank])):
        if rows:
            mapping += [f"## {title} ({len(rows)})", ""] + [f"- {r}" for r in rows] + [""]
    (out / "MAPA.md").write_text("\n".join(mapping), encoding="utf-8")
    write_index(out)
    nums = [float(m.group(1)) for m in (re.match(r"Art\. (\d+(?:\.\d+)?)", u["id"]) for u in units) if m]
    gaps = sorted({int(x) for a, b in zip(nums, nums[1:]) if b - a > 1 for x in range(int(a) + 1, int(b))})
    repeated = [u["id"] for u in units if re.search(r" \(\d+\)$", u["id"])]
    if repeated:
        print(f"WARNING: {len(repeated)} ids repeat (several laws in one file?) and got a suffix, e.g. {repeated[0]}")
    huge = [u["id"] for u in units if len(u["lines"]) > 200]
    if huge:
        print(f"WARNING: very long units, probably an annex or guide swallowed whole: {', '.join(huge[:5])}")
    if len(preamble) > total * 0.15:
        print(f"WARNING: {len(preamble) * 100 // total}% of the lines are outside units — review the end of MAPA.md")
    print(f"{len(units)} units in {len(files)} files · {len(preamble)} lines outside units · {len(skipped)} quoted · "
          f"{len(blank)} pages without text\nmap: {out / 'MAPA.md'}")
    if gaps:
        print(f"WARNING: missing article numbers {gaps[:20]} — check them in the PDF")


def slug(section: str) -> str:
    plain = unicodedata.normalize("NFKD", section).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:60].strip("-") or "general"


def write_index(library: Path):
    """index.md: which file to open. Verifiable counts and tags appear once the library is enriched."""
    rows = ["# index", "", "| Module | File | Units | Verifiable-in-code (yes/partial/no) | Tags |", "|---|---|---|---|---|"]
    for f in sorted(library.glob("*.md")):
        if f.name in ("MAPA.md", "index.md"):
            continue
        text = f.read_text(encoding="utf-8")
        module = (re.search(r"(?m)^- Module: (.*)$", text) or [None, ""])[1]
        v = collections.Counter(re.findall(r"(?m)^- Verifiable-in-code: (\w+)", text))
        tags = sorted({x.strip() for line in re.findall(r"(?m)^- Tags: (.*)$", text) for x in line.split(";")} - {""})
        counts = f"{v['yes']}/{v['partial']}/{v['no']}" if v else "pendiente (enrich)"
        rows.append(f"| {module} | {f.name} | {len(re.findall(r'(?m)^### ', text))} | {counts} | {'; '.join(tags[:8])} |")
    (library / "index.md").write_text("\n".join(rows) + "\n", encoding="utf-8")


def blocks_of(library: Path) -> dict:
    """id -> (file, block) for the files `build` wrote."""
    out = {}
    for f in sorted(library.glob("*.md")):
        if f.name == "MAPA.md":
            continue
        for part in re.split(r"(?m)^(?=### \[)", f.read_text(encoding="utf-8"))[1:]:
            out[part.split("\n", 1)[0].split("] ", 1)[1].strip()] = (f, part.rstrip())
    return out


def cmd_enrich(library: Path, work: Path):
    todo = {i: b for i, (_, b) in blocks_of(library).items() if "\nDerived:" not in b}
    if not todo:
        die("nothing to enrich")
    if (work / "batches").exists():
        die(f"{work} already has batches")
    (work / "batches").mkdir(parents=True)
    rules = (HERE / "prompts" / "enrich.md").read_text(encoding="utf-8")
    ids = list(todo)
    for n in range(0, len(ids), BATCH):
        part = ids[n:n + BATCH]
        name = f"{n // BATCH + 1:03d}"
        (work / "batches" / f"{name}.md").write_text(
            f"{rules}\n<requirements ids=\"{'; '.join(part)}\">\n" + "\n\n".join(todo[i] for i in part)
            + "\n</requirements>\n", encoding="utf-8")
        (work / "batches" / f"{name}.ids.json").write_text(json.dumps(part, ensure_ascii=False), encoding="utf-8")
    print(f"{len(ids)} units in {-(-len(ids) // BATCH)} batches. Next (paid): python align.py run {work}")


def cmd_apply(work: Path, library: Path):
    blocks, answers, errors = blocks_of(library), {}, []
    sent = "".join(f.read_text(encoding="utf-8") for f in sorted((work / "batches").glob("*.md")))
    for f in sorted((work / "batches").glob("*.ids.json")):
        stem = f.name.split(".")[0]
        ans = work / "answers" / f"{stem}.json"
        asked = json.loads(f.read_text(encoding="utf-8"))
        if not ans.exists():
            errors.append(f"batch {stem}: not answered")
            continue
        for r in json.loads(ans.read_text(encoding="utf-8-sig")):
            i = r.get("id") if isinstance(r, dict) else None
            if i not in asked or r.get("verifiable") not in ("yes", "partial", "no", "none"):
                errors.append(f"batch {stem}: bad answer for '{i}'")
            elif i not in blocks or blocks[i][1] not in sent:
                errors.append(f"batch {stem}: the text of '{i}' changed after it was asked; enrich again")
            else:
                answers[i] = r
        errors += [f"batch {stem}: no answer for '{i}'" for i in asked if i not in answers]
    if errors:
        die("nothing written:\n" + "\n".join(errors[:20]))
    one = lambda s: " ".join(str(s or "").split())[:300]
    by_file = collections.defaultdict(list)
    for i, r in answers.items():
        by_file[blocks[i][0]].append((blocks[i][1], r))
    for f, items in by_file.items():
        text = f.read_text(encoding="utf-8")
        for block, r in items:
            code = "no" if r["verifiable"] == "none" else r["verifiable"]
            evidence = ("Ninguna: " if r["verifiable"] == "none" else "") + (one(r.get("evidence")) or "n/a")
            text = text.replace(block, f"{block}\nDerived:\n- Verifiable-in-code: {code}\n"
                                       f"- Evidence if not code-verifiable: {evidence}\n"
                                       f"- What to look for in code: {one(r.get('look_for')) or 'n/a'}", 1)
        f.write_text(text, encoding="utf-8")
    write_index(library)
    left = sum(1 for _, b in blocks_of(library).values() if "\nDerived:" not in b)
    print(f"{len(answers)} units enriched · {left} still without it" + (" (run enrich again)" if left else ""))


def cmd_list(folder: Path):
    for d in sorted(x for x in folder.iterdir() if (x / "MAPA.md").exists()) if folder.is_dir() else []:
        blocks = blocks_of(d)
        done = sum(1 for _, b in blocks.values() if "\nDerived:" in b)
        source = next((x for x in (d / "MAPA.md").read_text(encoding="utf-8").splitlines() if x.startswith("Fuente:")), "")
        print(f"{d.name}: {len(blocks)} units · {done} enriched · {source}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["detect", "build", "lines", "cut", "verify", "enrich", "apply", "list"])
    ap.add_argument("source", nargs="?")
    ap.add_argument("target", nargs="?")
    ap.add_argument("extra", nargs="?")
    ap.add_argument("--split-numerals", action="store_true")
    ap.add_argument("--tag", default="")
    ap.add_argument("--unit", default="article")
    ap.add_argument("--cite", default="")
    ap.add_argument("--pages", default="", help="first-last, for files that hold several documents")
    a = ap.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    if a.command == "list":
        cmd_list(Path(a.source or HERE / "libraries"))
    elif not a.source:
        die(f"{a.command} needs a path; see --help")
    elif a.command == "detect":
        cmd_detect(Path(a.source))
    elif not a.target:
        die(f"{a.command} needs two paths; see --help")
    elif a.command == "lines":
        cmd_lines(Path(a.source), Path(a.target))
    elif a.command == "cut":
        if not a.extra:
            die("cut takes: <pdf> <map.json> <library_dir> --tag X")
        cmd_cut(Path(a.source), Path(a.target), Path(a.extra), a.tag or die("--tag required"), a.cite)
    elif a.command == "verify":
        cmd_verify(Path(a.source), Path(a.target))
    elif a.command == "build":
        cmd_build(Path(a.source), Path(a.target), a.tag, a.unit, a.cite, a.pages, a.split_numerals)
    elif a.command == "enrich":
        cmd_enrich(Path(a.source), Path(a.target))
    else:
        cmd_apply(Path(a.source), Path(a.target))


if __name__ == "__main__":
    main()
