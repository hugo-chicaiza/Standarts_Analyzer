#!/usr/bin/env python3
"""PostToolUse hook: record which files kit agents actually read or searched, for measured (not self-reported) coverage.

Appends JSON lines to <project>/.devsecops/out/trace.jsonl only when that project has a .devsecops/ folder.
Never blocks and never fails the tool call (always exits 0).
"""
import datetime as dt
import json
import os
import sys
from pathlib import Path


def main():
    try:
        data = json.loads(sys.stdin.read() or "{}")
        if not isinstance(data, dict):
            return
        tool = str(data.get("tool_name", ""))
        if tool not in ("Read", "Grep", "Glob", "NotebookRead"):
            return
        cwd = Path(str(data.get("cwd") or os.getcwd()))
        root = next((p for p in [cwd, *cwd.parents] if (p / ".devsecops").is_dir()), None)
        if root is None:
            return
        out = root / ".devsecops" / "out"
        if not out.is_dir() or out.is_symlink():
            return
        ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
        target = ti.get("file_path") or ti.get("notebook_path") or ti.get("path") or ""
        rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
               "agent": str(data.get("agent_type") or "main"), "tool": tool, "path": str(target)[:500]}
        if tool == "Read":
            rec["offset"], rec["limit"] = ti.get("offset"), ti.get("limit")
        elif tool == "Grep":
            rec["pattern"] = str(ti.get("pattern", ""))[:120]
            rec["glob"] = str(ti.get("glob", ""))[:120]
        with open(out / "trace.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception:  # tracing must never interfere with the session
        pass


if __name__ == "__main__":
    main()
    sys.exit(0)
