#!/usr/bin/env python3
"""Everything final in one folder, to move between machines.

  bundle.py export --project <repo> --out <folder>   # context, profiles, cross, the packs they use and the libraries
  bundle.py import <folder> --project <repo>         # puts each file back; never overwrites a different one
The folder may hold licensed standard text: move it privately, never commit it to a public repository.
"""
import argparse
import filecmp
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from align import KIT  # noqa: E402

PROJECT = [".devsecops/PROJECT_CONTEXT.md", ".devsecops/config.json", ".devsecops/decisions.json",
           ".devsecops/requirements", ".devsecops/standards"]


def files_under(path: Path):
    return [path] if path.is_file() else sorted(f for f in path.rglob("*") if f.is_file()) if path.is_dir() else []


def plan_export(project: Path, packs_dir: Path, libraries: Path) -> list:
    """(source, path inside the bundle)."""
    out = [(f, Path("project") / f.relative_to(project)) for rel in PROJECT for f in files_under(project / rel)]
    used = [p.name[:-len("-profile.md")] for p in (project / ".devsecops" / "requirements").glob("*-profile.md")]
    for pack in used:
        out += [(f, Path("packs") / f.relative_to(packs_dir)) for f in files_under(packs_dir / pack)]
    return out + [(f, Path("libraries") / f.relative_to(libraries)) for f in files_under(libraries)]


def copy_all(pairs: list) -> tuple:
    done, clashes = 0, []
    for src, dst in pairs:
        if dst.exists():
            if not filecmp.cmp(src, dst, shallow=False):
                clashes.append(str(dst))
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        done += 1
    return done, clashes


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["export", "import"])
    ap.add_argument("folder", nargs="?", type=Path, help="bundle to import")
    ap.add_argument("--project", type=Path, required=True)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    packs, libraries = KIT / "ExternalLibraries", HERE / "libraries"
    if a.cmd == "export":
        if not a.out or (a.out.exists() and any(a.out.iterdir())):
            sys.exit("error: --out must be a new or empty folder")
        done, clashes = copy_all([(s, a.out / rel) for s, rel in plan_export(a.project, packs, libraries)])
        (a.out / ".gitignore").write_text("*\n", encoding="utf-8")
    else:
        if not a.folder or not a.folder.is_dir():
            sys.exit("error: give the bundle folder to import")
        targets = {"project": a.project, "packs": packs, "libraries": libraries}
        done, clashes = copy_all([(f, base / f.relative_to(a.folder / name))
                                  for name, base in targets.items() for f in files_under(a.folder / name)])
    print(f"{done} files copied")
    for c in clashes[:20]:
        print(f"NOT overwritten (differs): {c}")
    sys.exit(1 if clashes else 0)


if __name__ == "__main__":
    main()
