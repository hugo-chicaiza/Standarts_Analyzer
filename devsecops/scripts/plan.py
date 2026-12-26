#!/usr/bin/env python3
"""Plan review shards for large codebases: split source into components that one agent pass can really cover,
ranked by risk signals, so assessments are honest about coverage and spend effort where it matters.

Usage: python plan.py [project_dir] [--max-loc 6000] [--changed-since <git-ref>] [--files <list.txt>]
Writes .devsecops/out/shards.json and prints a ranked table. Stdlib only.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan import EXAMPLE_PATH, list_files, load_config, resolve_bin, safe_dir  # noqa: E402

CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".java", ".kt", ".scala", ".cs",
            ".go", ".rb", ".php", ".rs", ".swift", ".dart", ".c", ".h", ".cc", ".cpp", ".hpp", ".sql", ".tf", ".sh",
            ".ps1", ".yml", ".yaml"}
RISK = [  # (weight, regex) — signals that code handles something an attacker wants
    (5, r"\b(auth|login|session|token|jwt|oauth|saml|password|credential|permission|role|rbac|acl)\w*"),
    (5, r"\b(transfer|payment|withdraw|deposit|balance|ledger|journal|refund|payout|amount|monto|saldo|transferencia|retiro|deposito|asiento)\w*"),
    (4, r"\b(execute|raw|text\(|cursor|query|sql|exec|eval|subprocess|shell|pickle|deserializ|yaml\.load)\b"),
    (4, r"\b(crypt|encrypt|decrypt|hmac|sign|verify|hsm|pin|pan|key|secret|cipher)\w*"),
    (3, r"\b(admin|approve|aprobar|supervisor|override|limit|limite)\w*"),
    (3, r"\b(upload|download|file|path|url|redirect|fetch|request\.)\w*"),
    (2, r"@(app|router)\.(get|post|put|patch|delete)|\bRoute\b|\bController\b|\bendpoint\b"),
]
RISK_RX = [(w, re.compile(r, re.I)) for w, r in RISK]


def changed_files(root: Path, ref: str):
    g = resolve_bin("git", root)
    if not g:
        return None
    r = subprocess.run([g, "-C", str(root), "diff", "--name-only", ref, "--"], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None
    files = {l.strip() for l in r.stdout.splitlines() if l.strip()}
    r2 = subprocess.run([g, "-C", str(root), "ls-files", "--others", "--exclude-standard"], capture_output=True, text=True, timeout=120)
    return files | {l.strip() for l in r2.stdout.splitlines() if l.strip()}


def main():
    args = sys.argv[1:]
    root = Path(next((a for a in args if not a.startswith("--") and not re.fullmatch(r"\d+", a)
                      and (args.index(a) == 0 or not args[args.index(a) - 1].startswith("--"))), ".")).resolve()
    max_loc = int(args[args.index("--max-loc") + 1]) if "--max-loc" in args else 6000
    since = args[args.index("--changed-since") + 1] if "--changed-since" in args else None
    cfg, _ = load_config(root)
    files, _ = list_files(root, cfg["exclude"])
    only = changed_files(root, since) if since else None
    listed = args[args.index("--files") + 1] if "--files" in args else None
    if listed:  # incremental run: exactly these files, never their whole directory
        only = set(Path(listed).read_text(encoding="utf-8").splitlines())

    info = {}
    for p in files:
        rel = p.relative_to(root).as_posix()
        if p.suffix.lower() not in CODE_EXT or (only is not None and rel not in only):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        loc = sum(1 for l in text.splitlines() if l.strip())
        score = sum(w * min(len(rx.findall(text)), 20) for w, rx in RISK_RX) + sum(w * 10 for w, rx in RISK_RX if rx.search(rel))
        info[rel] = {"loc": loc, "risk": score, "test": bool(EXAMPLE_PATH.search(rel))}

    def split(prefix: str, members: list) -> list:
        loc = sum(info[m]["loc"] for m in members)
        if loc <= max_loc or all(m.count("/") <= prefix.count("/") for m in members):
            return [(prefix or ".", members)]
        groups, loose = {}, []
        depth = prefix.count("/") + (1 if prefix else 0)
        for m in members:
            parts = m.split("/")
            if len(parts) - 1 > depth:
                groups.setdefault("/".join(parts[:depth + 1]), []).append(m)
            else:
                loose.append(m)
        if not groups:
            return [(prefix or ".", members)]
        out = []
        for g, ms in sorted(groups.items()):
            out += split(g, ms)
        if loose:  # files sitting directly in a split directory: scope them file by file
            out.append(("|".join(sorted(loose)), loose))
        return out

    prod = [f for f in info if listed or not info[f]["test"]]
    tests = [f for f in info if info[f]["test"]]
    leaves = split("", prod)
    # pack small neighbouring leaves (sorted by path = locality) into shards up to max_loc
    packed, cur, cur_loc = [], [], 0
    for name, members in sorted(leaves):
        loc = sum(info[m]["loc"] for m in members)
        if cur and cur_loc + loc > max_loc:
            packed.append(cur)
            cur, cur_loc = [], 0
        cur.append((name, members))
        cur_loc += loc
    if cur:
        packed.append(cur)
    shards = []
    for group in packed:
        members = [m for _, ms in group for m in ms]
        scope = sorted(members) if listed else sorted({p for name, _ in group for p in name.split("|")})
        loc = sum(info[m]["loc"] for m in members)
        risk = sum(info[m]["risk"] for m in members)
        shards.append({"shard": " + ".join(n if "|" not in n else f"{n.split('|')[0].rsplit('/', 1)[0]}/*" for n, _ in group),
                       "files": len(members), "loc": loc, "risk_score": risk,
                       "risk_density": round(risk / max(loc, 1) * 100, 1), "scope": ",".join(scope),
                       "top_files": [m for m in sorted(members, key=lambda m: -info[m]["risk"])[:5]]})
    shards.sort(key=lambda s: -s["risk_score"])
    for i, s in enumerate(shards, 1):
        s["priority"] = i
    total_loc = sum(v["loc"] for k, v in info.items() if not v["test"])
    result = {"max_loc_per_shard": max_loc, "changed_since": since, "total_source_files": len(prod),
              "total_source_loc": total_loc, "test_files": len(tests), "test_loc": sum(info[t]["loc"] for t in tests),
              "single_pass_ok": total_loc <= max_loc, "shards": shards}
    out = safe_dir(root / ".devsecops" / "out", root) / "shards.json"
    out.write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(f"source: {len(prod)} files / {total_loc} LOC (+ {len(tests)} test files)"
          f"{' changed since ' + since if since else ''}; max {max_loc} LOC per shard -> {len(shards)} shard(s)")
    print(f"{'#':>3}  {'risk':>6}  {'loc':>6}  {'files':>5}  shard")
    for s in shards[:30]:
        print(f"{s['priority']:>3}  {s['risk_score']:>6}  {s['loc']:>6}  {s['files']:>5}  {s['shard']}")
    if len(shards) > 30:
        print(f"... {len(shards) - 30} more in shards.json")
    print("wrote .devsecops/out/shards.json")


if __name__ == "__main__":
    main()
