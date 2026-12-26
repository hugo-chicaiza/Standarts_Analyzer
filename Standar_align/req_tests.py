#!/usr/bin/env python3
"""List requirements that no test claims with a `REQ <standard> <id>` tag. Report only; a tag does not prove anything."""
import re
import sys
from pathlib import Path

CODE = {".py", ".ts", ".tsx", ".js", ".jsx", ".java", ".kt", ".cs", ".go", ".rb", ".php", ".rs", ".sql"}
SKIP = {"node_modules", ".git", ".devsecops", ".github", "venv", ".venv", "dist", "build"}


def is_test(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    return path.suffix in CODE and (any(p in ("tests", "test", "__tests__", "e2e") for p in parts[:-1])
                                    or re.search(r"(^test_|_test$|\.test$|\.spec$)", path.stem.lower()) is not None)


def covered(wanted: list, text: str) -> set:
    """Ids may contain spaces ("Art. 4"), so look for each wanted one; "Art. 4" must not match "Art. 40" or "Art. 4 num. 1"."""
    return {(s, i) for s, i in wanted
            if re.search(rf"\bREQ[ :]+{re.escape(s)} +{re.escape(i)}(?!\w|\.\w| num\.| \()", text)}


def tags(root: Path, wanted: list) -> set:
    found = set()
    for f in root.rglob("*"):
        rel = f.relative_to(root)
        if f.is_file() and not SKIP & set(rel.parts) and is_test(rel):
            found |= covered(wanted, f.read_text(encoding="utf-8", errors="ignore"))
    return found


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    wanted = [tuple(x.split(" ", 1)) for x in
              (root / ".github" / "devsecops_requirements.txt").read_text(encoding="utf-8").splitlines() if x]
    found = tags(root, wanted)
    missing = [w for w in wanted if w not in found]
    print(f"{len(wanted) - len(missing)} of {len(wanted)} requirements have a tagged test")
    for standard, rid in missing:
        print(f"  no test: {standard} {rid}")


if __name__ == "__main__":
    main()
