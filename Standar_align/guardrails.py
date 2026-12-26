#!/usr/bin/env python3
"""Standar_align, step 3: turn the approved profiles of a project into controls used while the code is written.

  guardrails.py --project <repo> --out <folder> [--draft]

Writes into <folder> only; you copy what you want into the repository:
  DEV_REQUIREMENTS.md   what the code must satisfy, by standard, with where to look (from the profiles), for people and coding agents
  CLAUDE.snippet.md     the rule that makes a coding agent use it before and after changing code
  devsecops-gate.yml    GitHub Actions: deterministic scan and gate on every pull request (no AI, no cost)
  pre-push              git hook with the same checks, locally
  INSTALL.md
No AI. Licensed pack text is never copied: packs contribute ids and their "what to look for" hint.
"""
import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
import align  # noqa: E402  (locates the kit)
import asvs  # noqa: E402
import standards  # noqa: E402

GITLEAKS_VERSION = "8.30.1"
CODE_OWNERS = standards.CODE_OWNERS | {"FE", "FRONTEND"}


def die(msg):
    sys.exit(f"guardrails: {msg}")


def in_code(row: dict) -> bool:
    owners = {o.strip().upper() for o in row["owner"].split(",") if o.strip()}
    if row["status"] == "conditional" and not owners:
        return True  # the kit verifies these in code too
    return row["status"] in ("applicable", "conditional") and bool(owners & CODE_OWNERS)


def requirements(project: Path, draft: bool):
    """(sections, notes) from every profile the project has."""
    sections, notes = [], []
    for path in sorted((project / ".devsecops" / "requirements").glob("*-profile.md")):
        name = path.name[:-len("-profile.md")]
        if name == "asvs":
            prof, lib = asvs.read_profile(path), asvs.load_library()
        elif (standards.LIBS / name / "pack.json").is_file():
            prof, lib = standards.read_profile(path), standards.load_pack(name)
        else:
            notes.append(f"{name}: pack not installed in the kit, skipped")
            continue
        approved = prof["meta"].get("approved_by", "").strip()
        if not approved and not draft:
            notes.append(f"{name}: profile not approved, skipped (use --draft to include it)")
            continue
        items = []
        for row in prof["rows"]:
            q = lib.get(row["id"])
            if not q or not in_code(row) or q.get("code", "yes") == "no":
                continue
            # ASVS is CC BY-SA and may be quoted; pack text is licensed and stays in the kit
            check = q["text"] if name == "asvs" else (q.get("look_for") or "")
            if check.strip().lower() in ("", "n/a"):
                check = f"see the text: standards.py list {name} --ids \"{row['id']}\""
            items.append((row["id"], row["owner"], check, row["reason"],
                          "condition" if row["status"] == "conditional" else ""))
        if items:
            sections.append((name, approved or "NOT APPROVED (draft)", items))
    return sections, notes


def kit_ref() -> tuple:
    def git(*a):
        r = subprocess.run(["git", "-C", str(align.KIT.parent), *a], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else ""
    url = git("remote", "get-url", "origin")
    repo = url.split("github.com")[-1].lstrip(":/").removesuffix(".git") if "github.com" in url else "OWNER/KIT_REPO"
    return repo, git("rev-parse", "HEAD") or "PIN_A_COMMIT_SHA"


WORKFLOW = """name: devsecops-gate
on: [pull_request]
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/checkout@v4
        with:
          repository: {repo}
          ref: {sha}   # pinned: update on purpose
          path: .kit
      - uses: actions/setup-python@v5
        with:
          python-version: "PY_VERSION"
      - run: pip install semgrep bandit pip-audit
      - name: Scan before and after, fail only on new problems (no AI)
        env:
          BASE_SHA: ${{{{ github.event.pull_request.base.sha }}}}
        run: |
          mv .kit "$RUNNER_TEMP/kit"
          SCAN="$RUNNER_TEMP/kit/KIT_DIR/scripts/scan.py"
          git worktree add "$RUNNER_TEMP/base" "$BASE_SHA"
          python "$SCAN" "$RUNNER_TEMP/base"
          python "$SCAN" .
          python .github/devsecops_gate.py "$RUNNER_TEMP/base/.devsecops/out/candidates.json" .devsecops/out/candidates.json --require semgrep,bandit
      - name: No secret in any of the new commits (even one removed later)
        env:
          BASE_SHA: ${{{{ github.event.pull_request.base.sha }}}}
        run: docker run --rm -v "$PWD:/repo" ghcr.io/gitleaks/gitleaks:vGITLEAKS git /repo --log-opts="--diff-merges=first-parent $BASE_SHA..HEAD" --redact --exit-code 1
      - name: Requirements still without a test (report only)
        run: python .github/devsecops_req_tests.py
"""

HOOK = """#!/bin/sh
# Optional, copy to .git/hooks/pre-push. Needs only gitleaks. A pushed secret is already exposed, so it is checked here;
# everything else is checked by CI. Looks at the commits being pushed, not at the files in the working folder.
command -v gitleaks >/dev/null || { echo "install gitleaks (https://github.com/gitleaks/gitleaks) or delete this hook"; exit 1; }
status=0
while read -r local_ref sha remote_ref remote_sha; do
  case "$sha" in *[!0]*) ;; *) continue ;; esac   # branch deletion
  # $1 is the remote being pushed to; first-parent diffs also show what was added only inside a merge commit
  if git cat-file -e "$remote_sha" 2>/dev/null; then range="$remote_sha..$sha"; else range="$sha --not --remotes=$1"; fi
  gitleaks git . --log-opts="--diff-merges=first-parent $range" --redact --no-banner --exit-code 1 </dev/null || status=1
done
exit $status
"""

SNIPPET = """## Security requirements while coding
- Before changing a module, read its rows in `docs/security/DEV_REQUIREMENTS.md` and design for them.
- Add a test for every requirement your change implements and tag it in a comment: `REQ <standard> <id>`, for example
  `REQ asvs 1.2.4`. CI lists the requirements that still have no test.
- Before opening a pull request run `/devsecops:review changes` and fix what it reports.
- Never weaken a control, the gate or the profiles to make a check pass; say what cannot be met and why.
"""

INSTALL = """# Install (review each file first; nothing was written to the repository)
1. `DEV_REQUIREMENTS.md` -> `docs/security/`
2. append `CLAUDE.snippet.md` to the repository's `CLAUDE.md`
3. `devsecops_gate.py`, `devsecops_req_tests.py`, `devsecops_requirements.txt` -> `.github/`, `devsecops-gate.yml` -> `.github/workflows/`; make it a required check in branch protection
4. optional: `pre-push` -> `.git/hooks/pre-push`
The hook is optional and needs only gitleaks. Developers do not need semgrep or bandit: CI installs them.
5. protect `.github/` and `.devsecops/config.json` with CODEOWNERS: a pull request could otherwise weaken the gate

What this does and does not do: the gate is deterministic (secrets, dependencies, static analysis) and blocks only what a
change adds; findings you already have are not blocked. It does not prove a
requirement is met. That is checked by the coding rule, your tests, `/devsecops:review changes` and, before a release,
`pipeline.py . --incremental` (both use AI and cost money). Regenerate these files when a profile changes.
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--python", default="3.14", help="Python version of the project, used by the workflow")
    ap.add_argument("--draft", action="store_true", help="include profiles nobody approved yet")
    a = ap.parse_args()
    project, out = Path(a.project).resolve(), Path(a.out).resolve()
    if out == project or project in out.parents:
        die("--out must be outside the project")
    sections, notes = requirements(project, a.draft)
    for n in notes:
        print(f"note: {n}")
    if not sections:
        die("no code requirements found in any usable profile")
    out.mkdir(parents=True, exist_ok=True)
    lines = [f"# Requirements the code must meet — {project.name}", "",
             "Generated by Standar_align from the profiles in .devsecops/requirements. Do not edit: regenerate."]
    for name, approved, items in sections:
        lines += ["", f"## {name} ({len(items)}) — approved by: {approved}", ""]
        for rid, owner, check, where, cond in items:
            lines.append(f"- **{rid}** [{owner}{', ' + cond if cond else ''}] {' '.join(check.split())}"
                         + (f" _Where: {where}_" if where else ""))
    repo, sha = kit_ref()
    kit_dir = align.KIT.name
    for filename, text in (("DEV_REQUIREMENTS.md", "\n".join(lines) + "\n"), ("CLAUDE.snippet.md", SNIPPET),
                           ("devsecops-gate.yml", WORKFLOW.format(repo=repo, sha=sha).replace("KIT_DIR", kit_dir).replace("PY_VERSION", a.python).replace("GITLEAKS", GITLEAKS_VERSION)),
                           ("pre-push", HOOK), ("INSTALL.md", INSTALL),
                           ("devsecops_gate.py", (HERE / "gate_new.py").read_text(encoding="utf-8")),
                           ("devsecops_req_tests.py", (HERE / "req_tests.py").read_text(encoding="utf-8")),
                           ("devsecops_requirements.txt",
                            "".join(f"{n} {i[0]}\n" for n, _, items in sections for i in items))):
        (out / filename).write_text(text, encoding="utf-8", newline="\n")
    print(f"{sum(len(i) for _, _, i in sections)} requirements from {len(sections)} profiles -> {out}")


if __name__ == "__main__":
    main()
