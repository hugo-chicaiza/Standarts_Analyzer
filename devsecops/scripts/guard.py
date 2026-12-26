#!/usr/bin/env python3
"""PreToolUse guard (defense in depth). Exit 2 = block (stderr shown to Claude), exit 0 = allow.

Primary controls are elsewhere: kit agents have no Bash, and projects should add the permissions.deny rules
from templates/settings.json. This hook adds:
  1. Per-agent write allow-list for kit subagents (mechanical "read-only" enforcement).
  2. Protection of human-owned kit files (decisions, config, context, history) from any subagent.
  3. Secret-file access blocking for Read/Edit/Write/Grep/Glob/NotebookEdit and shell commands.
  4. Token-based detection of destructive / exfiltrating shell commands.
Fails CLOSED: any internal error blocks the call.
"""
import json
import os
import re
import shlex
import sys

# ---------------------------------------------------------------- secret files
SECRET_NAME = re.compile(
    r"""(^|/)(
        \.env(?!\.(example|sample|template|dist)$)[\w.-]*      # .env, .env.prod, .env_local, .envrc
      | [^/]*\.(pem|key|pfx|p12|jks|keystore|tfvars|tfstate|kdbx|ppk|asc|gpg)
      | id_(rsa|dsa|ecdsa|ed25519)(\.[\w]+)?
      | \.?(git-credentials|netrc|pgpass|npmrc|pypirc|htpasswd)
      | credentials(\.json|\.ya?ml)?
      | secrets?\.(json|ya?ml|toml|ini|env)
      | service[-_]?account[\w-]*\.json
      | \.aws/(credentials|config) | \.kube/config | \.docker/config\.json | \.ssh/[^/]+
    )$""", re.I | re.X)
PUBLIC_KEY_OK = re.compile(r"(^|/)[^/]*(\.pub|cert[^/]*\.pem|\.crt|ca[^/]*\.pem|public[^/]*\.pem)$", re.I)


def canon(p: str) -> str:
    """Normalize a path so aliases cannot dodge name checks (ADS ::$DATA, 8.3 names, trailing dots, links)."""
    p = str(p).strip().strip("'\"")
    p = re.sub(r"::?\$DATA$", "", p, flags=re.I)              # NTFS default stream
    m = re.match(r"^(.*[^/\\:]):[^/\\:]+$", p)                # name:altstream (but not a bare drive "C:")
    if m and not re.fullmatch(r"[A-Za-z]", m.group(1)):
        p = m.group(1)
    p = p.rstrip(" .") or p
    try:
        if os.path.exists(p):
            p = os.path.realpath(p)  # resolves 8.3 short names, symlinks, junctions
    except (OSError, ValueError):
        pass
    return p.replace("\\", "/")


SHORT_NAME = re.compile(r"(^|/)(env|\.env|id_rsa|id_ed2|id_ecd|creden|secret|terraf|npmrc|netrc|git-cr|pgpass)[^/]{0,2}~\d+(\.[^./]{0,3})?$", re.I)


def long_path(p: str) -> str:
    if os.name != "nt" or "~" not in p:
        return p
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        n = ctypes.windll.kernel32.GetLongPathNameW(p, buf, 1024)
        return buf.value if 0 < n < 1024 else p
    except (AttributeError, OSError):
        return p


def is_secret_path(p: str) -> bool:
    if SHORT_NAME.search(str(p).replace("\\", "/")):
        return True      # Windows 8.3 alias of a likely secret file
    c = canon(long_path(str(p)))
    if PUBLIC_KEY_OK.search(c):
        return False
    return bool(SECRET_NAME.search(c) or SECRET_NAME.search(str(p).replace("\\", "/")))


# ---------------------------------------------------------------- shell analysis
NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "scp", "sftp", "ftp", "rsync", "ssh", "telnet",
           "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer"}
INTERP_INLINE = {"python": ("-c",), "python3": ("-c",), "py": ("-c",), "node": ("-e", "--eval", "-p"),
                 "perl": ("-e", "-E"), "ruby": ("-e",), "php": ("-r",), "pwsh": ("-c", "-command", "-encodedcommand", "-e"),
                 "powershell": ("-c", "-command", "-encodedcommand", "-e"), "bash": ("-c",), "sh": ("-c",),
                 "zsh": ("-c",), "cmd": ("/c", "/k")}
INLINE_DANGER = re.compile(r"rmtree|remove\(|unlink|rmdir|os\.system|subprocess|shutil\.move|"
                           r"\.env\b|id_rsa|\.pem\b|credentials|unlinkSync|rmSync|writeFileSync|"
                           r"Remove-Item|Invoke-WebRequest|DownloadString|urlopen|requests\.(post|put)|socket", re.I)
PS_DELETE = {"remove-item", "ri", "rm", "rmdir", "rd", "del", "erase"}


OPERATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", ";;", "|&", "<(", ">(", "<", ">", ">>", "2>", "&>"}


def tokenize(cmd: str) -> list:
    """Quote- and comment-aware tokens; operators become separate tokens."""
    try:
        lx = shlex.shlex(cmd.replace("\r", ""), posix=True, punctuation_chars=";&|()<>")
        lx.whitespace = " \t"           # keep newlines as separators
        lx.whitespace_split = True
        return list(lx)
    except ValueError:                  # unbalanced quotes: fall back to a naive split (more blocking, not less)
        return re.findall(r"[;&|()<>]+|[^\s;&|()<>]+", cmd)


def split_commands(cmd: str):
    """Yield each simple command (argv list), including commands inside $(...) and backticks."""
    for inner in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", cmd):
        for s in inner:
            if s:
                yield from split_commands(s)
    for line in cmd.split("\n"):
        cur = []
        for t in tokenize(line) + [";"]:
            if t in OPERATORS or re.fullmatch(r"[;&|()<>]+", t):
                while cur and (re.match(r"^[A-Za-z_]\w*=", cur[0]) or cur[0] in ("sudo", "env", "command", "exec", "nohup", "time", "xargs")):
                    cur = cur[1:]
                if cur:
                    yield cur
                cur = []
            else:
                cur.append(t)


def verb(tok: str) -> str:
    v = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", v)


def strip_global_opts(v: str, args: list) -> list:
    out, i = [], 0
    takes_value = {"git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace"},
                   "kubectl": {"-n", "--namespace", "--context", "--kubeconfig", "-s", "--server"},
                   "helm": {"-n", "--namespace", "--kube-context"}}.get(v, set())
    while i < len(args):
        a = args[i]
        if a in takes_value:
            i += 2
            continue
        if v == "terraform" and a.startswith("-chdir"):
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def dangerous(v: str, a: list) -> str:
    al = [x.lower() for x in a]
    flags = " ".join(x for x in a if x.startswith("-"))
    if v == "rm":
        if any(x in ("-r", "-R", "--recursive") or (x.startswith("-") and not x.startswith("--") and "r" in x.lower()) for x in a):
            targets = [x for x in a if not x.startswith("-")]
            safe = all(re.fullmatch(r"(\./)?(node_modules|dist|build|coverage|__pycache__|\.pytest_cache|\.devsecops/out[\w/.-]*|tmp[\w/.-]*)/?", t) for t in targets) and targets
            if not safe:
                return "recursive delete"
    if v == "find" and ("-delete" in al or any(x in al for x in ("-exec", "-execdir")) and re.search(r"\brm\b", " ".join(al))):
        return "find with delete"
    if v in PS_DELETE and ("-recurse" in al or "-r" in al or "/s" in al):
        targets = [x for x in a if not x.startswith(("-", "/"))]
        if not all(re.fullmatch(r"(\.[/\\])?(node_modules|dist|build|coverage|__pycache__)[/\\]?", t) for t in targets) or not targets:
            return "recursive delete"
    if v == "git" and a:
        sub, rest = al[0], al[1:]
        if sub == "push" and any(x.startswith(("+", "-f", "--force", "--mirror", "--delete", "-d", ":")) or re.match(r"^\+|^:", x) for x in rest):
            return "destructive git push"
        if sub == "reset" and "--hard" in rest:
            return "git reset --hard"
        if sub == "clean" and re.search(r"-\w*f|--force", " ".join(rest)):
            return "git clean"
        if (sub == "restore" and not ("--staged" in rest and "--worktree" not in rest)) or (sub == "checkout" and "--" in rest):
            return "discarding working-tree changes"
        if (sub == "branch" and "-D" in a[1:]) or (sub == "stash" and rest[:1] in (["clear"], ["drop"])):
            return "deleting branches/stashes"
        if sub in ("filter-branch", "filter-repo") or (sub == "rebase" and rest) or (sub == "update-ref" and "-d" in rest):
            return "history rewrite"
    if v in ("terraform", "tofu") and al[:1] and al[0] in ("apply", "destroy", "import", "state"):
        return "infrastructure change"
    if v == "kubectl" and al[:1] and al[0] in ("delete", "apply", "replace", "scale", "patch", "drain", "cordon", "edit", "create", "exec"):
        return "cluster change"
    if v == "helm" and al[:1] and al[0] in ("install", "upgrade", "uninstall", "delete", "rollback"):
        return "cluster change"
    if v == "aws" and re.search(r"\b(rm|delete|terminate|put|create|update)", " ".join(al[:3])):
        return "cloud change"
    if v == "az" and re.search(r"\b(delete|create|update|set)\b", " ".join(al[:4])):
        return "cloud change"
    if v == "gcloud" and re.search(r"\b(delete|create|update|deploy)\b", " ".join(al[:4])):
        return "cloud change"
    if v in ("mkfs", "dd", "format", "diskpart", "shred", "wipefs", "vssadmin", "bcdedit", "reg"):
        return "system-level command"
    if v in ("sqlcmd", "psql", "mysql", "sqlite3", "mongo", "mongosh", "redis-cli") and re.search(
            r"\b(drop|truncate|delete\s+from|flushall|update\s+\w+\s+set)\b", " ".join(al), re.I):
        return "destructive database command"
    if v in NETWORK:
        if any(x.startswith("@") or "=@" in x or x.startswith("-T") or x in ("--upload-file", "-d", "--data", "--data-binary", "-F", "--form", "-InFile", "-Body") for x in a):
            return "network upload"
        if v in ("scp", "sftp", "rsync", "ftp", "nc", "ncat", "netcat", "telnet", "start-bitstransfer"):
            return "network transfer"
    if v in INTERP_INLINE:
        opts = INTERP_INLINE[v]
        for i, x in enumerate(al):
            x = "/" + x.lstrip("/") if v == "cmd" else x   # Git Bash writes cmd //c
            if x in opts:
                code = " ".join(a[i + 1:])
                if x in ("-encodedcommand", "-e") and v in ("pwsh", "powershell"):
                    return "encoded PowerShell command"
                m = INLINE_DANGER.search(code)
                if m:
                    return f"inline interpreter code ({m.group(0)})"
                for inner in split_commands(code):  # e.g. bash -c "rm -rf /"
                    r = analyze_simple(inner)
                    if r:
                        return r
    return ""


PATTERN_FIRST = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "findstr"}
SECRET_SAMPLES = [".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials", "secrets.yaml",
                  "terraform.tfvars", "server.key", ".npmrc", ".git-credentials"]


def glob_hits_secret(tok: str) -> bool:
    base = tok.replace("\\", "/").rsplit("/", 1)[-1]
    if not re.search(r"[*?\[]", base):
        return False
    import fnmatch
    return any(fnmatch.fnmatch(s, base) for s in SECRET_SAMPLES) and base not in ("*", "*.*", "?*")


def analyze_simple(toks: list) -> str:
    v = verb(toks[0])
    args = strip_global_opts(v, toks[1:])
    r = dangerous(v, args)
    if r:
        return r
    # grep-like tools: first positional is a search pattern, not a file
    if v in PATTERN_FIRST:
        pos = [i for i, t in enumerate(toks[1:], 1) if not t.startswith("-") and not (v == "findstr" and t.startswith("/"))]
        if pos and not any(t in ("-e", "--regexp", "-f") for t in toks):
            toks = toks[:pos[0]] + toks[pos[0] + 1:]
    if v in ("select-string", "sls"):
        toks = [t for i, t in enumerate(toks) if not (i > 0 and toks[i - 1].lower() == "-pattern")]
    for t in toks[1:]:
        if glob_hits_secret(t):
            return f"wildcard that matches secret files ({t})"
    # any token referencing a secret file, whatever the verb (except harmless metadata listing)
    listing_only = v in ("ls", "dir", "get-childitem", "gci", "test-path", "stat")
    git_harmless = v == "git" and args[:1] not in (["show"], ["cat-file"], ["diff"], ["log"], ["blame"], ["grep"], ["archive"])
    if not listing_only and not git_harmless:
        for t in toks[1:]:
            t2 = t.split("=", 1)[-1].lstrip("@<")
            if t2 and not t2.startswith("-") and is_secret_path(t2):
                return f"access to secret file {t2}"
            if re.search(r"(^|[/\\:])\.e['\"]*n['\"]*v(?![\w.]*\.(example|sample|template|dist))", t2) and v not in ("echo",):
                return "access to .env file"
    if v in ("source", ".") and len(toks) > 1:
        return "sourcing an environment file"
    return ""


def check_shell(cmd: str) -> str:
    if re.search(r"\b(iex|invoke-expression)\b", cmd, re.I) and re.search(r"\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b", cmd, re.I):
        return "running a downloaded script"
    if re.search(r"\b(curl|wget|iwr|irm)\b[^\n]*\|\s*(sudo\s+)?(ba|z|)sh\b|\b(ba|z|)sh\s+<\(\s*(curl|wget)", cmd, re.I):
        return "piping a downloaded script to a shell"
    if re.search(r"\[(system\.)?io\.(file|directory)\]::(delete|readall\w*|copy|move)", cmd, re.I):
        return ".NET file API call"
    cmds = list(split_commands(cmd))
    downloaded = set()
    for toks in cmds:
        v = verb(toks[0])
        if v in ("curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod"):
            for i, t in enumerate(toks):
                if re.fullmatch(r"-\w*[oO]|--output(-document)?|-outfile", t, re.I) and i + 1 < len(toks):
                    downloaded.add(toks[i + 1].lstrip("./"))
                m = re.match(r"--output(?:-document)?=(.+)", t)
                if m:
                    downloaded.add(m.group(1).lstrip("./"))
        elif downloaded:
            targets = {t.lstrip("./") for t in toks}
            if (v in ("sh", "bash", "zsh", "python", "python3", "py", "node", "pwsh", "powershell", "source", ".", "perl", "ruby")
                    and targets & downloaded) or toks[0].lstrip("./") in downloaded:
                return "executing a downloaded script"
        r = analyze_simple(toks)
        if r:
            return r
    return ""


# ---------------------------------------------------------------- per-agent writes
AGENT_WRITES = {
    "recon": [r"\.devsecops/out/inventory\.md$"],
    "appsec-reviewer": [r"\.devsecops/out/parts/appsec(-\d+)?\.json$"],
    "platform-reviewer": [r"\.devsecops/out/parts/platform\.json$"],
    "verifier": [r"\.devsecops/out/parts/_verdicts(-\d+)?\.json$"],
    "asvs-verifier": [r"\.devsecops/out/parts/asvs-[\w-]+\.json$"],
    "standards-verifier": [r"\.devsecops/out/parts/std-[\w-]+\.json$"],
    "cross-verifier": [r"\.devsecops/out/parts/_cross-\d+\.json$"],
}
HUMAN_OWNED = re.compile(r"\.devsecops/(decisions\.json|config\.json|PROJECT_CONTEXT\.md|history/|requirements/|context/)", re.I)


def check_write(path: str, agent: str) -> str:
    p = canon(path)
    if is_secret_path(path) and not PUBLIC_KEY_OK.search(p):
        return f"write to secret file {path}"
    if agent:
        if HUMAN_OWNED.search(p):
            return "subagents may not modify human-owned kit files (decisions, config, context, history)"
        if re.search(r"(^|/)externallibraries/", p, re.I):
            return "subagents may not modify licensed standard packs (ExternalLibraries/)"
        short = agent.split(":")[-1]
        if short in AGENT_WRITES and not any(re.search(rx, p) for rx in AGENT_WRITES[short]):
            return f"agent '{short}' may only write its own output file"
    return ""


# ---------------------------------------------------------------- main
def block(msg: str):
    print(f"devsecops guard blocked this action: {msg}. If it is truly intended, ask the user to run it manually.",
          file=sys.stderr)
    sys.exit(2)


def main():
    raw = sys.stdin.read()
    data = json.loads(raw)
    if not isinstance(data, dict):
        block("malformed hook input")
    tool = str(data.get("tool_name", ""))
    ti = data.get("tool_input")
    if not isinstance(ti, dict):
        block("malformed tool input")
    agent = str(data.get("agent_type") or "")

    if tool in ("Bash", "PowerShell"):
        cmd = ti.get("command")
        if not isinstance(cmd, str):
            block("malformed command")
        if agent.split(":")[-1] in AGENT_WRITES:
            block("kit agents are read-only and have no shell access")
        r = check_shell(cmd)
        if r:
            block(r)
    elif tool in ("Read", "NotebookRead"):
        fp = ti.get("file_path") or ti.get("notebook_path") or ""
        if is_secret_path(str(fp)):
            block(f"reading secret file {fp}; report its presence/location instead")
    elif tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        fp = str(ti.get("file_path") or ti.get("notebook_path") or "")
        r = check_write(fp, agent)
        if r:
            block(r)
    elif tool in ("Grep", "Glob"):
        for k in ("path", "glob", "pattern"):
            v = ti.get(k)
            if k == "pattern" and tool == "Grep":
                continue  # a regex search pattern is not a path
            if isinstance(v, str) and v and (is_secret_path(v) or re.search(r"(^|[/\\*{,])\.env(?![\w.]*\.(example|sample|template|dist))", v, re.I)):
                if tool == "Glob" and k == "pattern":
                    continue  # listing names is fine; contents are protected by Read/Grep
                block(f"{tool} over secret files ({v})")
        if tool == "Grep" and ti.get("output_mode") == "content" and not ti.get("path") and not ti.get("glob"):
            pass  # repo-wide content grep: ripgrep honors .gitignore; secret files usually ignored
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # fail closed
        print(f"devsecops guard error ({type(e).__name__}); blocking for safety", file=sys.stderr)
        sys.exit(2)
