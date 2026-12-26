#!/usr/bin/env python3
"""Progressive, resumable assessment pipeline: one short-lived step at a time, checkpointed to disk.

Why: running every agent inside one long session holds all of them in memory at once. Here each LLM step is a
separate `claude -p --agent <agent>` process that exits when done; deterministic steps are plain Python. Every step
writes its result to .devsecops/out/ and its status to .devsecops/out/state.json, so an interrupted run resumes
where it stopped.

Independent LLM steps (review shards, ASVS/pack/verify batches) run in parallel (pipeline.jobs). A failed step is retried
and does not cancel its siblings; on a claude.ai usage limit the pipeline sleeps until the reset time and continues.

Usage (from anywhere):
  python pipeline.py <project> [--fresh] [--asvs-only|--no-asvs] [--standards-only|--no-standards] [--max-loc 6000] [--budget 4] [--verify-batch 8]
         [--incremental] [--jobs 4] [--verify-scope high|all] [--max-wait-hours 6] [--model-review sonnet] [--model-verify opus] [--dry-run]
Stages: scan, sbom, ssdf (supply-chain controls, no LLM), plan, recon, appsec-<n> (one per shard), platform, [asvs-plan, asvs-<chapter>-<n>, asvs-score], [std-<pack>-plan, std-<pack>-<group>-<n>],
        prepare, verify-<n> (batches), finalize, summary, [std-<pack>-score], render.  Re-running without --fresh skips stages already marked done.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
sys.path.insert(0, str(HERE))
import asvs  # noqa: E402
import incremental  # noqa: E402
from scan import safe_dir  # noqa: E402
import standards  # noqa: E402

# changes that the platform reviewer has to look at: CI, containers, IaC, configuration, dependencies
PLATFORM_PATHS = re.compile(
    r"(^|/)(\.github|\.gitlab|k8s|kubernetes|helm|charts|terraform|infra|deploy)/|(^|/)(Dockerfile|docker-compose|Caddyfile|"
    r"nginx|\.env|\.gitlab-ci|CODEOWNERS|SECURITY\.md)|\.(tf|ya?ml|toml|ini|conf|cfg|lock)$|"
    r"(^|/)(package(-lock)?\.json|requirements[\w-]*\.txt|go\.(mod|sum)|pom\.xml|build\.gradle)$", re.I)

PY = sys.executable
LLM_TOOLS = "Read,Grep,Glob,Write"
# Child kit scripts print UTF-8 regardless of the console code page (Windows defaults to cp1252 when piped)
CHILD_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


LIMIT_HIT = re.compile(r"(hit|reached) your [\w -]*limit", re.I)
LIMIT_RESET = re.compile(r"resets\s+(?:at\s+)?(\d{1,2})(?::(\d\d))?\s*([ap]m)(?:\s*\(([^)]+)\))?", re.I)
LIMIT_RESET_DATE = re.compile(r"resets\s+(?:on\s+)?(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun)", re.I)
MAX_LIMIT_WAITS = 6  # per step: never loop for ever on a limit that does not clear


def limit_wait_seconds(message: str, at: dt.datetime = None):
    """Seconds until a claude.ai usage limit resets; None if the message is not a usage limit; infinity if the reset is
    a date (weekly limit), which is not worth sleeping on. `at` is an aware datetime (default: now)."""
    if not LIMIT_HIT.search(message or ""):
        return None
    if LIMIT_RESET_DATE.search(message):
        return float("inf")
    m = LIMIT_RESET.search(message)
    if not m:
        return 1800.0  # limit without a readable reset time: probe again in 30 minutes
    hour = int(m.group(1)) % 12 + (12 if m.group(3).lower() == "pm" else 0)
    at = at or dt.datetime.now().astimezone()
    try:
        from zoneinfo import ZoneInfo
        at = at.astimezone(ZoneInfo(m.group(4)))
    except Exception:  # no tz database (stock Windows): the CLI prints the machine's own time zone
        pass
    delta = (at.replace(hour=hour, minute=int(m.group(2) or 0), second=0, microsecond=0) - at).total_seconds() % 86400
    if delta > 86400 - 900:  # the reset time has only just passed
        delta = 0
    return delta + 60


class Pipeline:
    def __init__(self, root: Path, a):
        self.root, self.a = root, a
        self.out = safe_dir(root / ".devsecops" / "out", root)
        self.state_path = self.out / "state.json"
        self.state = {} if a.fresh else self._load(self.state_path, {})
        self.state.setdefault("stages", {})
        self.state.setdefault("started", now())
        self.claude = shutil.which("claude")
        cfg = self._load(root / ".devsecops" / "config.json", {}) or {}
        self.cfg = cfg if isinstance(cfg, dict) else {}
        pl = self.cfg.get("pipeline") if isinstance(self.cfg.get("pipeline"), dict) else {}
        self.max_loc = a.max_loc or int(pl.get("max_loc") or 3000)
        self.budget = a.budget or float(pl.get("budget_per_step") or 4)
        self.verify_batch = a.verify_batch or int(pl.get("verify_batch") or 8)
        self.timeout = a.timeout or int(pl.get("timeout_minutes") or 45)

        def pick(flag, key, default):
            return flag if flag is not None else pl[key] if pl.get(key) is not None else default

        self.jobs = max(1, int(pick(a.jobs, "jobs", 4)))
        self.retries = max(0, int(pick(None, "retries", 1)))
        self.max_wait = max(0.0, float(pick(a.max_wait_hours, "limit_wait_hours", 6))) * 3600
        self.verify_scope = str(pick(a.verify_scope, "verify_scope", "high")).lower()
        if self.verify_scope not in ("high", "all"):
            sys.exit("pipeline.verify_scope must be 'high' or 'all'")
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.resume_at = 0.0  # epoch: no step starts before this while a usage limit is active
        self.baseline_path = self.out / "baseline.json"
        self.changed = None  # list of changed paths on an incremental code review, None on a full one
        models = {"recon": "opus", "review": "opus", "asvs": "opus", "verify_high": "opus", "verify_other": "opus",
                  "summary": "opus"}
        if isinstance(self.cfg.get("models"), dict):
            models.update({k: v for k, v in self.cfg["models"].items() if isinstance(v, str) and v})
        models.setdefault("standards", models["asvs"])
        if a.model_review:
            models.update(recon=a.model_review, review=a.model_review, asvs=a.model_review, standards=a.model_review)
        if a.model_verify:
            models.update(verify_high=a.model_verify, verify_other=a.model_verify)
        self.models = models

    @staticmethod
    def _load(p, default):
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    def save(self):
        with self.lock:
            self.state["updated"] = now()
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state, indent=1), encoding="utf-8")
            os.replace(tmp, self.state_path)

    def candidates(self) -> list:
        return [c for name in ("candidates.json", "dast-candidates.json")
                for c in self._load(self.out / name, []) or [] if isinstance(c, dict)]

    @staticmethod
    def candidate_key(c: dict) -> str:
        return f"{c.get('tool')}|{c.get('rule')}|{c.get('file')}"

    def start_run(self):
        """Decide full or incremental, and whether saved stages belong to this run."""
        a = self.a
        if a.dry_run or a.asvs_only or a.standards_only:
            if a.fresh:
                self.save()
            return
        snap = incremental.snapshot(self.root)
        base = self._load(self.baseline_path, {})
        mode, identity = "full", ""
        if a.incremental:
            if not isinstance(base.get("files"), dict):
                print("[info] no baseline yet (no completed run with this version): running a full assessment")
            else:
                delta = incremental.changed(base["files"], snap)
                if len(incremental.relevant(delta)) > incremental.MAX_CHANGED_SHARE * max(len(snap), 1):
                    print(f"[info] {len(delta)} files changed, too many for an incremental run: running a full assessment")
                else:
                    mode, identity, self.changed = "incremental", incremental.digest(base["files"], snap), delta
                    print(f"[info] incremental since {base.get('date')}: {len(delta)} changed path(s)")
        other_run = self.state.get("mode", "full") != mode or (mode == "incremental" and self.state.get("identity") != identity)
        # an incremental request only resumes its own unfinished run: a finished (or older-version) state audited other code
        stale = a.incremental and (self.state.get("result") == "complete" or "snapshot" not in self.state)
        if a.fresh or other_run or stale:
            self.archive_parts()
            self.state = {"stages": {}, "started": now()}
        self.state.update(mode=mode, identity=identity)
        if not self.state["stages"]:  # only a run that starts now audits these files; a resumed one keeps its own
            self.state["snapshot"] = snap
        inventory = self.out / "inventory.md"
        if mode == "incremental" and inventory.exists():  # scan.py clears it; an incremental run reuses it
            (self.out / "inventory.previous.md").write_bytes(inventory.read_bytes())
        self.save()

    def sync_cross(self):
        """Saved plans and verdicts are only valid for the cross they were made with (no file and --no-cross: none)."""
        f = self.root / ".devsecops" / "standards" / "cross.json"
        used = "" if getattr(self.a, "no_cross", False) or not f.exists() else hashlib.sha256(f.read_bytes()).hexdigest()
        if used == self.state.get("cross", ""):
            return
        stale = ("asvs", "std-", "cross-", "_cross-", "verify-", "prepare", "finalize", "summary", "render")
        self.state["stages"] = {k: v for k, v in self.state["stages"].items() if not k.startswith(stale)}
        parts = self.out / "parts"
        old = [p for pat in ("asvs-*.json", "std-*.json", "_cross-*.json") for p in parts.glob(pat)]
        if old:
            dest = self.out / f"parts-{dt.datetime.now():%Y%m%d-%H%M%S-%f}"
            dest.mkdir()
            for p in old:
                p.rename(dest / p.name)
        self.state["cross"] = used
        self.save()

    def archive_parts(self):
        """prepare reads every part, so a fresh run must not see the previous ones. They are paid output: keep them."""
        old = sorted((self.out / "parts").glob("*.json"))
        old += [p for p in [self.out / "trace.jsonl"] if p.exists()]  # measured coverage is per run
        if old:
            dest = self.out / f"parts-{dt.datetime.now():%Y%m%d-%H%M%S-%f}"
            dest.mkdir()
            for p in old:
                p.rename(dest / p.name)

    def done(self, name):
        return self.state["stages"].get(name, {}).get("status") == "done"

    def mark(self, name, status, **kw):
        with self.lock:
            st = self.state["stages"].setdefault(name, {})
            st.update(status=status, **kw)
            st["ended" if status in ("done", "failed") else "started"] = now()
            self.save()

    # ------------------------------------------------------------- step runners
    def py(self, name, script, *args):
        if self.done(name):
            print(f"[skip] {name} (done)")
            return True
        print(f"[run ] {name}")
        if self.a.dry_run:
            return True
        self.mark(name, "running")
        r = subprocess.run([PY, str(HERE / script), *args], cwd=self.root, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env=CHILD_ENV)
        print("       " + "\n       ".join((r.stdout.strip() or r.stderr.strip()).splitlines()[-6:]))
        if r.returncode != 0:
            self.mark(name, "failed", error=(r.stderr or r.stdout)[-600:])
            return False
        self.mark(name, "done")
        return True

    def llm(self, name, agent, prompt, expect: Path, model=None, budget=None, context=""):
        if self.done(name) and expect.exists():
            print(f"[skip] {name} (done)")
            return True
        print(f"[run ] {name}  (agent {agent})")
        if self.a.dry_run:
            print(f"       prompt: {prompt[:160]}")
            return True
        if not self.claude:
            self.mark(name, "failed", error="claude CLI not found on PATH")
            return False
        cmd = [self.claude, "-p", "--plugin-dir", str(KIT), "--permission-mode", "dontAsk",
               "--allowedTools", LLM_TOOLS, "--output-format", "json", "--max-budget-usd", str(budget or self.budget)]
        if agent:
            cmd += ["--agent", f"devsecops:{agent}"]
        if model:
            cmd += ["--model", model]
        failures = waits = 0
        while True:
            if not self.wait_until_resume():
                return False
            if expect.exists():
                expect.unlink()  # never accept a stale output from an earlier attempt
            self.mark(name, "running")
            ok, error, meta = self.attempt(name, cmd, expect, f"{prompt}\n\n{context}".strip())
            if ok:
                return True
            wait = limit_wait_seconds(f"{meta.get('result') or ''} {error}")
            if wait is not None:
                waits += 1
                if wait > self.max_wait or waits > MAX_LIMIT_WAITS:
                    print(f"       {name}: usage limit, not waiting (rerun the same command after the reset)")
                    return False
                with self.lock:
                    self.resume_at = max(self.resume_at, time.time() + wait)
                    self.state["limit_waits"] = self.state.get("limit_waits", 0) + 1
                until = dt.datetime.fromtimestamp(self.resume_at).strftime("%H:%M")
                print(f"       {name}: usage limit, waiting until {until} and resuming automatically")
                self.mark(name, "waiting", resume_at=until)
                continue
            failures += 1
            if failures > self.retries or "budget" in str(meta.get("subtype", "")):  # a budget cap would only repeat
                return False
            print(f"       {name}: retry {failures}/{self.retries}")

    def wait_until_resume(self) -> bool:
        while not self.stop.is_set():
            left = self.resume_at - time.time()  # wall clock, so a suspended laptop does not over-sleep
            if left <= 0:
                return True
            self.stop.wait(min(left, 30))
        return False

    def attempt(self, name, cmd, expect: Path, stdin: str):
        """One `claude -p` process. Returns (ok, error text, CLI metadata) and records status and cost."""
        try:
            r = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               input=stdin, timeout=self.timeout * 60)
        except subprocess.TimeoutExpired:
            self.mark(name, "failed", error=f"timeout after {self.timeout} min")
            return False, f"timeout after {self.timeout} min", {}
        meta = {}
        try:
            meta = json.loads(r.stdout or "{}")
        except ValueError:
            pass
        cost = meta.get("total_cost_usd")
        ok = r.returncode == 0 and not meta.get("is_error") and expect.exists()
        if ok and expect.suffix == ".json":
            try:
                json.loads(expect.read_text(encoding="utf-8"))
            except ValueError as e:
                ok, meta["result"] = False, f"output is not valid JSON: {e}"
        denials = [d.get("tool_name") for d in meta.get("permission_denials", [])]
        summary = (meta.get("result") or r.stderr or "")[-400:].replace("\n", " ")
        print(f"       {name}: {'ok' if ok else 'FAILED'} · cost ${cost or 0:.2f} · turns {meta.get('num_turns')}"
              + (f" · denied {denials}" if denials else "") + f"\n       {summary[:300]}")
        with self.lock:
            self.state["cost_usd"] = round(self.state.get("cost_usd", 0) + (cost or 0), 4)
            total = round(self.state["stages"].get(name, {}).get("cost") or 0, 4) + (cost or 0)  # all attempts
            if ok:
                self.mark(name, "done", cost=total, turns=meta.get("num_turns"))
            else:
                self.mark(name, "failed", error=summary, cost=total, denials=denials)
        return ok, "" if ok else summary, meta

    def llm_group(self, steps: list) -> bool:
        """Run independent LLM steps, `jobs` at a time. Every step runs even if another fails."""
        if not steps:
            return True
        ex = ThreadPoolExecutor(max_workers=1 if self.a.dry_run else self.jobs)
        try:
            futures = [ex.submit(self.llm, *args, **kw) for args, kw in steps]
            return all([f.result() for f in futures])
        except BaseException:
            self.stop.set()  # Ctrl+C: wake sleeping workers and start nothing else
            raise
        finally:
            ex.shutdown(wait=True, cancel_futures=True)

    # ------------------------------------------------------------- the plan
    def run(self):
        a = self.a
        self.start_run()
        if not a.dry_run:
            self.sync_cross()
        steps_ok = (self.py("scan", "scan.py", ".") and self.py("sbom", "sbom.py", ".")
                    and self.py("ssdf", "ssdf.py", ".", *(["--no-api"] if a.no_api else []))
                    and self.dast_step()
                    and self.plan_step())
        if not steps_ok:
            return self.finish(False)
        shards = self._load(self.out / "shards.json", {})
        inc = self.changed is not None
        scopes = ["full"] if not inc and shards.get("single_pass_ok", True) else [s["scope"] for s in shards.get("shards", []) if not inc or s.get("files")]
        seen = set(self._load(self.baseline_path, {}).get("candidates", []))
        new_hits = sorted({str(c.get("file")) for c in self.candidates()
                           if c.get("file") and (self.candidate_key(c) not in seen or c.get("tool") == "dast")}) if inc else []
        only_note = (" These files changed since the last audit. Report problems in them or CAUSED by them, even when the "
                     "effect shows in unchanged code: read callers and dependents as needed.") if inc else \
            " Code outside these prefixes is context only — do not report on it."

        self.state["shards"] = scopes
        self.save()

        previous = self.out / "inventory.previous.md"
        if inc and previous.exists() and not (self.out / "inventory.md").exists():
            (self.out / "inventory.md").write_bytes(previous.read_bytes())
        if inc and (self.out / "inventory.md").exists():
            print("[skip] recon (incremental: reusing inventory.md)")
        elif not self.llm("recon", "recon", "Map the attack surface for scope: full. Write .devsecops/out/inventory.md. "
                          "Keep it under 150 lines; mark directories you did not explore.", self.out / "inventory.md",
                          model=self.models["recon"]):
            return self.finish(False)
        reviews = []
        for i, scope in enumerate(scopes, 1):
            name = f"appsec-{i}"
            reviews.append(((name, "appsec-reviewer",
                             f"Review shard {i}/{len(scopes)}. In-scope path prefixes: {scope}.{only_note} Write your output to "
                             f".devsecops/out/parts/{name}.json (exactly this file name). Use dismissed_candidates only "
                             f"for candidates whose file is in scope.", self.out / "parts" / f"{name}.json"),
                            {"model": self.models["review"]}))
        platform = [(("platform", "platform-reviewer", "Review the platform scope (CI/CD, IaC, containers, config, "
                        "dependencies, secrets). Controls already decided deterministically are in "
                        ".devsecops/out/ssdf.json (pinned actions, workflow token permissions, branch protection, signing, "
                        "secret scanning settings, lockfiles/hashes, SBOM/provenance, SECURITY.md, scheduled scans, SAST/SCA "
                        "presence): do NOT re-check or re-report those. Spend effort on what scripts cannot judge: runtime "
                        "configuration, CI script injection, container/IaC risks, triage of dependency CVEs and secrets. "
                        "Write .devsecops/out/parts/platform.json.",
                        self.out / "parts" / "platform.json"), {"model": self.models["review"]})]
        if not inc or any(PLATFORM_PATHS.search(p) for p in self.changed + new_hits):
            reviews += platform
        else:
            print("[skip] platform (no CI, infrastructure, configuration or dependency change)")
        if not self.llm_group(reviews):
            return self.finish(False)
        asvs_on = (self.root / ".devsecops" / "requirements" / "asvs-profile.md").exists() and not a.no_asvs
        packs = [] if a.no_standards or a.asvs_only else self.standard_packs()
        crossed = (self.root / ".devsecops" / "standards" / "cross.json").exists() and not a.no_cross
        if crossed and (asvs_on or packs) and not self.cross_verify(asvs_on, packs):
            return self.finish(False)
        # ASVS is scored right after its verification: external packs reuse its verdicts (crosswalk) in this run
        if asvs_on and not (self.asvs_verify() and self.py("asvs-score", "asvs.py", "score", ".")):
            return self.finish(False)
        if a.asvs_only:
            return self.finish(self.py("render", "findings.py", "render", "."))
        for pk in packs:
            if not self.standards_verify(pk):
                return self.finish(False)
        if a.standards_only:
            ok = all(self.py(f"std-{pk}-score", "standards.py", "score", pk, ".") for pk in packs)
            return self.finish(ok and self.py("render", "findings.py", "render", "."))
        scope_arg = "full"
        if inc:
            listed = self.out / "scope.txt"
            listed.write_text("\n".join(sorted(set(self.changed) | set(new_hits))), encoding="utf-8")
            scope_arg = f"@{listed}"
        parts = self.out / "parts"
        if not a.dry_run and not any(not p.name.startswith("_") for p in parts.glob("*.json")):
            parts.mkdir(exist_ok=True)  # nothing to review: prepare still has to reconcile scanners and history
            (parts / "incremental.json").write_text('{"findings": []}', encoding="utf-8")
        if not self.py("prepare", "findings.py", "prepare", ".", "--scope", scope_arg):
            return self.finish(False)
        draft = self._load(self.out / "draft.json", {})
        # Token economy: scanner-deterministic findings (secrets, dependency CVEs) cannot be dropped by the verifier,
        # so they are not sent to it; high/critical go to the strongest model, the rest to a cheaper one.
        todo = [f for f in draft.get("findings", []) if not (f.get("auto_promoted") and f.get("deterministic"))]
        high = [f["draft_id"] for f in todo if f.get("severity") in ("critical", "high")]
        rest = [f["draft_id"] for f in todo if f.get("severity") not in ("critical", "high")]
        vb = self.verify_batch
        batches = [(high[i:i + vb], self.models["verify_high"]) for i in range(0, len(high), vb)]
        if self.verify_scope == "all":
            batches += [(rest[i:i + vb], self.models["verify_other"]) for i in range(0, len(rest), vb)]
        elif rest:
            print(f"[skip] verify of {len(rest)} medium/low/info finding(s) (verify_scope=high): marked as not reviewed")
        checks = [((f"verify-{n}", "verifier", f"Verify ONLY these draft findings from .devsecops/out/draft.json: "
                    f"{', '.join(batch)}. Write .devsecops/out/parts/_verdicts-{n}.json (exactly this name) "
                    f"with one verdict per listed draft_id.", self.out / "parts" / f"_verdicts-{n}.json"),
                   {"model": model}) for n, (batch, model) in enumerate(batches, 1)]
        current = {step[0][3].name for step in checks}
        for old in (self.out / "parts").glob("_verdicts*.json"):  # draft ids are reused between runs
            if old.name not in current and not a.dry_run:
                old.unlink()
        if not self.llm_group(checks):
            return self.finish(False)
        if not self.py("finalize", "findings.py", "finalize", "."):
            return self.finish(False)
        if a.llm_summary:
            self.llm("summary", None,
                     "Read .devsecops/out/findings.json (only meta, stats, coverage and each finding's id, severity, title, "
                     "category) and .devsecops/PROJECT_CONTEXT.md section 1. Write .devsecops/out/parts/_summary.json as "
                     '{"posture": "2-4 sentences in business terms", "top_risks": ["<=5 items, each citing the DSO ids it is '
                     'about and the business consequence"]}. Do not list strengths (the engine derives them) and never '
                     'describe a control as sound or complete if any open finding concerns it. Use only facts present in '
                     "those files.", self.out / "parts" / "_summary.json", model=self.models["summary"], budget=1)
        else:
            self.deterministic_summary()
        for pk in packs:
            if not self.py(f"std-{pk}-score", "standards.py", "score", pk, "."):
                return self.finish(False)
        ok = self.py("render", "findings.py", "render", ".")
        return self.finish(ok)

    def plan_step(self) -> bool:
        args = [".", "--max-loc", str(self.max_loc)]
        if self.changed is not None:
            listed = self.out / "changed-files.txt"
            listed.write_text("\n".join(self.changed), encoding="utf-8")
            args += ["--files", str(listed)]
        return self.py("plan", "plan.py", *args)

    def requirement_flags(self) -> list:
        return ["--incremental"] if self.a.incremental else []

    def dast_step(self) -> bool:
        """DAST runs only when enabled and authorized in config.json; an unreachable target is recorded, not fatal."""
        d = self.cfg.get("dast") if isinstance(self.cfg.get("dast"), dict) else {}
        if self.a.no_dast or d.get("enabled") is False:  # on by default; only an explicit false disables it
            print("[skip] dast (disabled in config.json or --no-dast)")
            return True
        return self.py("dast", "dast.py", ".")

    def deterministic_summary(self):
        """Executive summary built from data (no LLM): counts, worst open findings, coverage gaps."""
        r = self._load(self.out / "findings.json", {})
        st, fs = r.get("stats", {}), [f for f in r.get("findings", []) if f.get("status") == "open"]
        bys = st.get("by_severity", {})
        sev = ", ".join(f"{bys[k]} {k}" for k in ("critical", "high", "medium", "low", "info") if bys.get(k)) or "none"
        gaps = [c["area"] for c in r.get("coverage", []) if c.get("status") == "not_checked"]
        worst = fs[:5]
        posture = (f"{st.get('open', 0)} open findings ({sev}); {st.get('new', 0)} new and {st.get('resolved', 0)} resolved "
                   f"since the previous run. "
                   + (f"Highest risk: {worst[0]['id']} — {worst[0]['title']}. " if worst else "")
                   + (f"Not examined in this run: {', '.join(gaps[:4])}{'…' if len(gaps) > 4 else ''}." if gaps else ""))
        risks = [f"{f['id']} ({f['severity']}): {f['title']}" for f in worst]
        (self.out / "parts" / "_summary.json").write_text(json.dumps({"posture": posture, "top_risks": risks}, ensure_ascii=False),
                                                          encoding="utf-8")
        print("[run ] summary (deterministic, no LLM)")

    def profile_rows(self, name: str) -> dict:
        """The same rows the planner used: ASVS and pack profiles have different id formats."""
        return (asvs.validate(self.root) if name == "asvs" else standards.validate(name, self.root))[2].get("rows", {})

    @staticmethod
    def brief(ids: list, texts: dict, rows: dict, intros=()) -> str:
        """The batch's exact requirement text and profile rows, so the agent does not spend turns reading files.
        Built in memory and sent on stdin; this step does not write it to disk."""
        parts = list(intros)
        for i in ids:
            if i in texts:
                r = rows.get(i)
                parts.append(texts[i] + (f"\nProfile row: status={r['status']} · owner={r['owner'] or '?'} · "
                                         f"why/where={r['reason'] or '-'}" if r else ""))
        return ("<requirements>\n" + "\n\n".join(parts) + "\n</requirements>") if parts else ""

    def asvs_verify(self) -> bool:
        """Verify the approved ASVS profile: deterministic split, then one short agent process per chapter batch."""
        if not self.py("asvs-plan", "asvs.py", "plan", ".", *self.requirement_flags()):
            return False
        plan = self._load(self.out / "asvs-plan.json", {})
        lib = KIT / "references" / "asvs" / "5.0.0"
        texts = {i: f"{i} [L{r['level']}] ({r['chapter']} / {r['section_title']}) {r['text']}"
                 for i, r in asvs.load_library().items()}
        rows = self.profile_rows("asvs")
        steps = []
        for b in (x for x in plan.get("batches", []) if not x["name"].endswith("-cross")):
            ch_files = ", ".join((lib / p.name).as_posix() for ch in b["chapter"].split(",")
                                 for p in lib.glob(f"v{int(ch[1:]):02d}-*.md"))
            steps.append(((b["name"], "asvs-verifier",
                           f"Verify these OWASP ASVS 5.0.0 requirements ({b['chapter']}; exact text in "
                           f"{ch_files}): {', '.join(b['ids'])}. Write "
                           f".devsecops/out/parts/{b['name']}.json (exactly this name) with one verdict per id.",
                           self.out / "parts" / f"{b['name']}.json"),
                          {"model": self.models["asvs"],
                           "context": self.brief(b["ids"], texts, rows, asvs.intros(b["ids"]))}))
            steps[-1] = ((steps[-1][0][0], steps[-1][0][1], steps[-1][0][2] + incremental.recheck_hint(b), steps[-1][0][3]),
                         steps[-1][1])
        return self.llm_group(steps)

    def cross_verify(self, asvs_on: bool, packs: list) -> bool:
        """Plan every standard first, then verify what they share once; scoring stays per standard."""
        if asvs_on and not self.py("asvs-plan", "asvs.py", "plan", ".", *self.requirement_flags()):
            return False
        for pk in packs:
            if not self.py(f"std-{pk}-plan", "standards.py", "plan", pk, ".", *self.requirement_flags()):
                return False
        planned = (["asvs"] if asvs_on else []) + packs
        if not self.py("cross-plan", "cross_kit.py", "plan", ".", *planned):
            return False
        plan = self._load(self.out / "cross-plan.json", {})
        steps = [((b["name"], "cross-verifier",
                   f"Verify every check of these controls. Write .devsecops/out/parts/{b['name']}.json (exactly this name).",
                   self.out / "parts" / f"{b['name']}.json"),
                  {"model": self.models["standards"],
                   "context": "<controls>\n" + json.dumps(b["controls"], ensure_ascii=False) + "\n</controls>"})
                 for b in plan.get("batches", [])]
        return self.llm_group(steps) and self.py("cross-expand", "cross_kit.py", "expand", ".")

    def standard_packs(self) -> list:
        """External packs this project opted into: an installed pack plus a profile in .devsecops/requirements/."""
        libs = KIT / "ExternalLibraries"
        if not libs.is_dir():
            return []
        return [d.name for d in sorted(libs.iterdir()) if d.is_dir() and (d / "pack.json").is_file()
                and (self.root / ".devsecops" / "requirements" / f"{d.name}-profile.md").exists()]

    def standards_verify(self, pack: str) -> bool:
        """Verify one approved external-standard profile: deterministic split, then one agent process per batch."""
        if not self.py(f"std-{pack}-plan", "standards.py", "plan", pack, ".", *self.requirement_flags()):
            return False
        plan = self._load(self.out / f"std-{pack}-plan.json", {})
        lib = KIT / "ExternalLibraries" / pack
        texts, rows = standards.raw_blocks(pack), self.profile_rows(pack)
        steps = []
        for b in (x for x in plan.get("batches", []) if not x["name"].endswith("-cross")):
            files = ", ".join((lib / f).as_posix() for f in b.get("files", []))
            steps.append(((b["name"], "standards-verifier",
                           f"Verify these requirements of pack {pack} (exact text in {files}): {', '.join(b['ids'])}. "
                           f"Profile: .devsecops/requirements/{pack}-profile.md. Write .devsecops/out/parts/{b['name']}.json "
                           f"(exactly this name) with one verdict per id." + related_hint(b) + incremental.recheck_hint(b),
                           self.out / "parts" / f"{b['name']}.json"),
                          {"model": self.models["standards"], "context": self.brief(b["ids"], texts, rows)}))
        return self.llm_group(steps)

    def finish(self, ok):
        if ok and not (self.a.dry_run or self.a.asvs_only or self.a.standards_only) and self.state.get("snapshot"):
            self.baseline_path.write_text(json.dumps(
                {"date": now(), "mode": self.state.get("mode"), "files": self.state["snapshot"],
                 "candidates": sorted({self.candidate_key(c) for c in self.candidates()})}), encoding="utf-8")
        self.state["result"] = "complete" if ok else "incomplete"
        self.save()
        failed = [k for k, v in self.state["stages"].items() if v.get("status") == "failed"]
        print(f"\npipeline {'COMPLETE' if ok else 'STOPPED'} · total LLM cost ${self.state.get('cost_usd', 0):.2f}"
              + (f" · failed: {failed} (fix, then rerun the same command to resume)" if failed else ""))
        if ok:
            print("reports: .devsecops/out/report.html · REPORT.md · findings.sarif · sbom.cdx.json")
        return ok


def related_hint(batch: dict) -> str:
    """Prompt text for requirements a reviewed crosswalk marks `equal` to one already verified in this run."""
    rel = batch.get("related") if isinstance(batch.get("related"), dict) else {}
    items = []
    for i, ms in rel.items():
        for m in ms if isinstance(ms, list) else []:
            where = ", ".join(map(str, m.get("evidence", []))) or "searched: " + "; ".join(map(str, m.get("searched", [])))
            label = "ASVS" if m.get("target") == "asvs" else m.get("target")
            items.append(f"{i} = {label} {m.get('target_id')}: {m.get('verdict')} ({where})")
    if not items:
        return ""
    return (" Equivalent requirements already verified in this run (reviewed crosswalk, relation equal): "
            + " | ".join(items)[:2000] + ". Start from that evidence and confirm or refute it against the exact text of "
            "each requirement; your verdict still needs its own evidence.")


def main():
    # Never crash on output: a cp1252 console or a redirected file cannot encode every character
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Progressive DevSecOps assessment")
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--fresh", action="store_true", help="ignore previous checkpoints and start over")
    ap.add_argument("--max-loc", type=int, default=None, help="max source LOC per review shard (config: pipeline.max_loc)")
    ap.add_argument("--budget", type=float, default=None, help="max USD-equivalent per LLM step (config: pipeline.budget_per_step)")
    ap.add_argument("--verify-batch", type=int, default=None)
    ap.add_argument("--timeout", type=int, default=None, help="minutes per LLM step (config: pipeline.timeout_minutes)")
    ap.add_argument("--model-review", default=None, help="model for recon/reviewers (default: agent's own)")
    ap.add_argument("--model-verify", default=None, help="model for verifier (default: agent's own)")
    ap.add_argument("--incremental", action="store_true",
                    help="audit only what changed since the last completed run; unaffected verdicts are carried over")
    ap.add_argument("--jobs", type=int, default=None, help="LLM steps in parallel (config: pipeline.jobs, default 4)")
    ap.add_argument("--verify-scope", choices=["high", "all"], default=None,
                    help="findings sent to the AI verifier (config: pipeline.verify_scope, default high = critical/high)")
    ap.add_argument("--max-wait-hours", type=float, default=None,
                    help="longest sleep for a usage limit reset; 0 stops instead (config: pipeline.limit_wait_hours, default 6)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-asvs", action="store_true", help="skip ASVS verification even if a profile exists")
    ap.add_argument("--no-api", action="store_true", help="SSDF review without GitHub API calls (repo files only)")
    ap.add_argument("--no-dast", action="store_true", help="skip DAST even if enabled in config.json")
    ap.add_argument("--llm-summary", action="store_true", help="write the executive summary with an LLM (default: deterministic)")
    ap.add_argument("--asvs-only", action="store_true", help="only (re)verify the ASVS profile and re-render")
    ap.add_argument("--no-standards", action="store_true", help="skip external-standard packs (ExternalLibraries) even if profiles exist")
    ap.add_argument("--no-cross", action="store_true",
                    help="ignore .devsecops/standards/cross.json and verify every standard on its own")
    ap.add_argument("--standards-only", action="store_true", help="only (re)verify external-standard profiles and re-render")
    a = ap.parse_args()
    root = Path(a.project).resolve()
    if not (root / ".devsecops" / "PROJECT_CONTEXT.md").exists():
        sys.exit("missing .devsecops/PROJECT_CONTEXT.md — run /devsecops:init first")
    sys.exit(0 if Pipeline(root, a).run() else 1)


if __name__ == "__main__":
    main()
