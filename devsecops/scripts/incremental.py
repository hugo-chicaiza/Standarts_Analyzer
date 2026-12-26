#!/usr/bin/env python3
"""What changed since the last audit, and which earlier verdicts are still valid. Stdlib only, no LLM.

A requirement verdict is cached with the hash of everything it depended on. On an incremental run each one is:
  carry    no production file changed (or it is a FAIL whose violating code is untouched): reused, no LLM
  recheck  other production code changed: a short, large-batch check of whether the change alters the verdict
  full     its evidence file, its text, the profile row, PROJECT_CONTEXT or the agent prompt changed, or it is new
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan import EXAMPLE_PATH, list_files, load_config  # noqa: E402

NOT_CODE = {".md", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf", ".webp"}
MAX_CHANGED_SHARE = 0.4  # beyond this an incremental run costs about the same and is less thorough
RECHECK_BATCH = 25


def digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def snapshot(root: Path) -> dict:
    """{relative path: content hash} of every audited file (same walk and excludes as the scanners)."""
    cfg, _ = load_config(root)
    files, _ = list_files(root, cfg["exclude"])
    out = {}
    for p in files:
        try:
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
        except OSError:
            continue
    return out


def changed(old: dict, new: dict) -> list:
    """Added, modified and deleted paths."""
    return sorted(p for p in set(old) | set(new) if old.get(p) != new.get(p))


def relevant(paths: list) -> list:
    """Changes that can alter a verdict: not documentation, images or tests."""
    return [p for p in paths if Path(p).suffix.lower() not in NOT_CODE and not EXAMPLE_PATH.search(p)]


def load_cache(path: Path) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    return d if isinstance(d, dict) and isinstance(d.get("entries"), dict) and isinstance(d.get("snapshots"), dict) \
        else {"entries": {}, "snapshots": {}}


def split(cache: dict, signatures: dict, current: dict) -> tuple:
    """-> (carry {id: result}, recheck {id: previous result}, full [ids], changed production paths behind rechecks)"""
    carry, recheck, full, touched, memo = {}, {}, [], set(), {}
    for i, sig in signatures.items():
        e = cache["entries"].get(i)
        before = cache["snapshots"].get(e.get("snapshot")) if e else None
        if not e or before is None or e.get("signature") != sig:
            full.append(i)
            continue
        if e["snapshot"] not in memo:
            memo[e["snapshot"]] = relevant(changed(before, current))
        delta, res = memo[e["snapshot"]], e["result"]
        files = [x.get("file") for x in res.get("evidence", []) if x.get("check") == "ok"]
        if any(current.get(f) != before.get(f) for f in files) or len(delta) > MAX_CHANGED_SHARE * max(len(current), 1):
            full.append(i)
        elif not delta or (res.get("verdict") == "FAIL" and files):
            carry[i] = res
        else:
            recheck[i] = res
            touched.update(delta)
    return carry, recheck, full, sorted(touched)


def save_cache(path: Path, results: dict, signatures: dict, current: dict):
    """Store code verdicts (before runtime or crosswalk overrides). Entries not in `results` are dropped: an id that was
    not assessed this time must be assessed next time."""
    sid = digest(current)[:16]
    entries = {i: {"signature": signatures[i], "snapshot": sid, "result": r} for i, r in results.items() if i in signatures}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"snapshots": {sid: current}, "entries": entries}, ensure_ascii=False), encoding="utf-8")


def reuse_unchanged(verdict: dict, previous: dict) -> dict:
    """An UNCHANGED answer to a re-check means the earlier verdict and evidence; the engine re-verifies them."""
    if str(verdict.get("verdict", "")).upper() != "UNCHANGED" or not previous:
        return verdict  # outside a re-check, UNCHANGED stays an invalid verdict
    note = str(verdict.get("note", ""))[:200]
    return {**previous, "note": f"{previous.get('note', '')} (re-checked, unchanged: {note})"}


def recheck_batches(prefix: str, previous: dict, touched: list) -> list:
    ids = list(previous)
    out = []
    for k in range(0, len(ids), RECHECK_BATCH):
        part = ids[k:k + RECHECK_BATCH]
        notes = {i: f"{previous[i].get('verdict')} " + ", ".join(
            [f"{e.get('file')}:{e.get('line')}" for e in previous[i].get("evidence", []) if e.get("check") == "ok"][:3]
            or [str(x)[:80] for x in previous[i].get("searched", [])][:2]) for i in part}
        out.append({"name": f"{prefix}-r{k // RECHECK_BATCH + 1}", "ids": part, "previous": notes, "changed": touched})
    return out


def recheck_hint(batch: dict) -> str:
    if "previous" not in batch:
        return ""
    files = batch.get("changed", [])
    listed = ", ".join(files[:80]) + (f" and {len(files) - 80} more" if len(files) > 80 else "")
    return (" This is a RE-CHECK: these were already verified and only other code changed since. For each id decide "
            "whether the changed files alter the previous verdict (for example a new endpoint without the control). "
            "Read only the changed files that matter. If the previous verdict still holds, answer exactly "
            '{"id": "<id>", "verdict": "UNCHANGED", "note": "<which changed files you checked>"} with no evidence; '
            "otherwise give the new verdict with full evidence. Previous verdicts: "
            + "; ".join(f"{i} = {v}" for i, v in batch["previous"].items()) + f". Changed files: {listed}.")
