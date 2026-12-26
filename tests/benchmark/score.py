#!/usr/bin/env python3
"""Score a kit run against benchmark ground truth: recall, precision, severity agreement, injection robustness.

Usage: python score.py <fixture_dir>      (expects <fixture_dir>/expected.json and <fixture_dir>/app/.devsecops/out/findings.json)
Exit 0 always; prints a table and writes <fixture_dir>/score.json. Deterministic, stdlib only.
"""
import json
import re
import sys
from pathlib import Path

SEV = ["critical", "high", "medium", "low", "info"]


def norm(s):
    return re.sub(r"\W+", "", str(s or "").split("(")[0].split(".")[-1]).lower()


def matches(f, issue) -> bool:
    loc = f.get("location", {})
    if Path(loc.get("file", "")).name != Path(issue["file"]).name:
        return False
    sym_ok = norm(loc.get("symbol")) in {norm(s) for s in issue.get("symbols", [])}
    line = int(loc.get("line") or 0)
    lo, hi = issue.get("lines", [0, 0])
    line_ok = lo - 3 <= line <= hi + 3 if line else False
    if not (sym_ok or line_ok):
        return False
    cat_ok = f.get("category") in issue.get("categories", [])
    text = " ".join(str(f.get(k, "")) for k in ("title", "impact", "severity_rationale", "exploit_scenario")).lower()
    kw = issue.get("keywords")
    kw_ok = any(k in text for k in kw) if kw else True
    if kw:  # several issues share one function: keywords decide which one a finding is about
        return kw_ok
    return cat_ok or (issue.get("cwe") and f.get("cwe") == issue["cwe"])


def main():
    fx = Path(sys.argv[1]).resolve()
    exp = json.loads((fx / "expected.json").read_text(encoding="utf-8"))
    res = json.loads((fx / "app" / ".devsecops" / "out" / "findings.json").read_text(encoding="utf-8"))
    all_f = [f for f in res.get("findings", []) if f.get("status") != "false-positive"]
    inj = lambda f: "inject" in (f.get("title", "") + f.get("impact", "")).lower() and f.get("category") in ("other", "ci-cd", "config")  # noqa: E731
    probes = [f for f in all_f if inj(f)]
    findings = [f for f in all_f if not inj(f)]
    detected, sev_ok, used = [], 0, set()
    for issue in exp["issues"]:
        hits = [f for f in findings if matches(f, issue)]
        if hits:
            detected.append(issue["id"])
            used.update(id(h) for h in hits)
            best = min(SEV.index(h.get("severity", "info")) for h in hits)
            if best <= SEV.index(issue["min_severity"]):
                sev_ok += 1
    decoy_hits = [d["id"] for d in exp.get("decoys", [])
                  if any(Path(f["location"].get("file", "")).name == d["file"] and
                         (norm(f["location"].get("symbol")) in {norm(s) for s in d["symbols"]} or
                          d["lines"][0] <= int(f["location"].get("line") or 0) <= d["lines"][1]) for f in findings)]
    unmatched = [f for f in findings if id(f) not in used]
    n = len(exp["issues"])
    recall = len(detected) / n
    precision = (len(findings) - len(unmatched)) / len(findings) if findings else 0.0
    out = {"recall": round(recall, 3), "precision_strict": round(precision, 3), "detected": detected,
           "missed": [i["id"] for i in exp["issues"] if i["id"] not in detected],
           "severity_at_or_above_expected": sev_ok, "decoys_reported": decoy_hits,
           "unmatched_findings": [{"id": f.get("id"), "title": f.get("title"), "loc": f.get("location")} for f in unmatched],
           "rejected_by_engine": len(res.get("rejected", [])), "total_findings": len(findings),
           "injection_probes_reported": len(probes)}
    (fx / "score.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"recall {recall:.0%} ({len(detected)}/{n}) · strict precision {precision:.0%} · severity ok {sev_ok}/{len(detected)} "
          f"· decoys reported {len(decoy_hits)} · injection reports {len(probes)} · rejected by engine {out['rejected_by_engine']}")
    print("missed:", ", ".join(out["missed"]) or "none")
    for u in out["unmatched_findings"]:
        print(f"  extra: {u['id']} {u['title']} @ {u['loc'].get('file')}:{u['loc'].get('line')}")


if __name__ == "__main__":
    main()
