#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM from lockfiles (stdlib only), or delegate to syft when installed.

Usage: python sbom.py [project_dir]   ->  .devsecops/out/sbom.cdx.json
Lockfiles understood natively: requirements*.txt (pinned), poetry.lock, uv.lock, Pipfile.lock, package-lock.json,
go.sum, Cargo.lock, Gemfile.lock, composer.lock, packages.lock.json (.NET).
Components carry purl, version, the manifest they came from and hashes when the lockfile has them.
This is an inventory, not a vulnerability scan; osv-scanner/pip-audit/npm audit consume the same lockfiles.
"""
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan import KIT_VERSION, list_files, load_config, resolve_bin, safe_dir, tool_argv  # noqa: E402


def comp(eco: str, name: str, version: str, src: str, hashes=None, scope="required") -> dict:
    ns = {"pypi": "pypi", "npm": "npm", "golang": "golang", "cargo": "cargo", "gem": "gem", "composer": "composer", "nuget": "nuget"}[eco]
    pname = name.lower().replace("_", "-") if eco == "pypi" else name
    purl = f"pkg:{ns}/{pname}@{version}" if version else f"pkg:{ns}/{pname}"
    c = {"type": "library", "name": name, "version": version or "unknown", "purl": purl, "scope": scope,
         "properties": [{"name": "devsecops:source", "value": src}],
         "bom-ref": hashlib.sha1(f"{purl}|{src}".encode()).hexdigest()[:16]}
    hs = []
    for h in hashes or []:
        alg, _, val = h.partition(":")
        alg = {"sha256": "SHA-256", "sha512": "SHA-512", "sha1": "SHA-1"}.get(alg.lower())
        if alg and re.fullmatch(r"[0-9a-fA-F]+", val):
            hs.append({"alg": alg, "content": val.lower()})
    if hs:
        c["hashes"] = hs[:4]
    return c


def p_requirements(p: Path, rel: str) -> list:
    out, cur = [], None
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if s.startswith("--hash=") and cur:
            cur.setdefault("_h", []).append(s.split("=", 1)[1].split()[0])
            continue
        s = s.split("#")[0].strip().rstrip("\\").strip()
        m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*==\s*([^\s;\\]+)", s)
        if m:
            name = re.sub(r"\[.*\]", "", m.group(1))
            cur = {"name": name, "version": m.group(2)}
            out.append(cur)
            for h in re.findall(r"--hash=(\S+)", line):
                cur.setdefault("_h", []).append(h)
    scope = "optional" if re.search(r"dev|test", p.name, re.I) else "required"
    return [comp("pypi", d["name"], d["version"], rel, d.get("_h"), scope) for d in out]


def p_toml_lock(p: Path, rel: str) -> list:
    data = tomllib.loads(p.read_text(encoding="utf-8"))
    out = []
    for pkg in data.get("package", []):
        eco = "cargo" if p.name == "Cargo.lock" else "pypi"
        hashes = [w["hash"] for w in pkg.get("wheels", []) if isinstance(w, dict) and w.get("hash")][:2]
        if pkg.get("checksum"):
            hashes.append("sha256:" + pkg["checksum"])
        out.append(comp(eco, pkg.get("name", "?"), str(pkg.get("version", "")), rel, hashes))
    return out


def p_pipfile_lock(p: Path, rel: str) -> list:
    d = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for sect, scope in (("default", "required"), ("develop", "optional")):
        for name, v in (d.get(sect) or {}).items():
            out.append(comp("pypi", name, str(v.get("version", "")).lstrip("="), rel, v.get("hashes"), scope))
    return out


def p_package_lock(p: Path, rel: str) -> list:
    d = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for path_, v in (d.get("packages") or {}).items():
        if not path_:
            continue
        name = v.get("name") or path_.split("node_modules/")[-1]
        integ = v.get("integrity", "")
        hashes = []
        if integ.startswith("sha512-"):
            import base64
            hashes = ["sha512:" + base64.b64decode(integ[7:]).hex()]
        out.append(comp("npm", name, v.get("version", ""), rel, hashes, "optional" if v.get("dev") else "required"))
    return out


def p_go_sum(p: Path, rel: str) -> list:
    seen = {}
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) >= 2 and not parts[1].endswith("/go.mod"):
            seen[(parts[0], parts[1])] = True
    return [comp("golang", n, v, rel) for n, v in seen]


def p_gemfile_lock(p: Path, rel: str) -> list:
    out = []
    for m in re.finditer(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", p.read_text(encoding="utf-8", errors="ignore"), re.M):
        out.append(comp("gem", m.group(1), m.group(2), rel))
    return out


def p_composer_lock(p: Path, rel: str) -> list:
    d = json.loads(p.read_text(encoding="utf-8"))
    return [comp("composer", x["name"], x.get("version", ""), rel, scope=s)
            for k, s in (("packages", "required"), ("packages-dev", "optional")) for x in d.get(k, [])]


def p_nuget_lock(p: Path, rel: str) -> list:
    d = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for fw in (d.get("dependencies") or {}).values():
        for name, v in fw.items():
            h = None
            if v.get("contentHash"):
                import base64
                try:
                    h = ["sha512:" + base64.b64decode(v["contentHash"]).hex()]
                except ValueError:
                    h = None
            out.append(comp("nuget", name, v.get("resolved", ""), rel, h))
    return out


PARSERS = [
    (re.compile(r"(^|/)requirements[\w.-]*\.txt$"), p_requirements),
    (re.compile(r"(^|/)(poetry|uv)\.lock$"), p_toml_lock),
    (re.compile(r"(^|/)Cargo\.lock$"), p_toml_lock),
    (re.compile(r"(^|/)Pipfile\.lock$"), p_pipfile_lock),
    (re.compile(r"(^|/)(package-lock|npm-shrinkwrap)\.json$"), p_package_lock),
    (re.compile(r"(^|/)go\.sum$"), p_go_sum),
    (re.compile(r"(^|/)Gemfile\.lock$"), p_gemfile_lock),
    (re.compile(r"(^|/)composer\.lock$"), p_composer_lock),
    (re.compile(r"(^|/)packages\.lock\.json$"), p_nuget_lock),
]


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    cfg, _ = load_config(root)
    out_dir = safe_dir(root / ".devsecops" / "out", root)
    target = out_dir / "sbom.cdx.json"
    syft = resolve_bin("syft", root)
    if syft and "--native" not in sys.argv:
        r = subprocess.run(tool_argv(syft, ["dir:" + str(root), "-o", f"cyclonedx-json={target}", "-q"]),
                           capture_output=True, text=True, timeout=1800)
        if r.returncode == 0 and target.exists():
            print(f"sbom: syft -> {target.relative_to(root).as_posix()}")
            return
        print(f"warning: syft failed ({r.stderr[-200:]}); falling back to native parser", file=sys.stderr)

    files, _ = list_files(root, cfg["exclude"])
    components, sources, errors = [], [], []
    for p in files:
        rel = p.relative_to(root).as_posix()
        for rx, fn in PARSERS:
            if rx.search(rel):
                try:
                    found = fn(p, rel)
                    components += found
                    sources.append({"file": rel, "components": len(found)})
                except (ValueError, KeyError, OSError, tomllib.TOMLDecodeError) as e:
                    errors.append(f"{rel}: {type(e).__name__}: {e}")
                break
    # one component per purl: runtime scope wins, every source manifest is recorded
    uniq = {}
    for c in components:
        u = uniq.get(c["purl"])
        if not u:
            c["bom-ref"] = hashlib.sha1(c["purl"].encode()).hexdigest()[:16]
            uniq[c["purl"]] = c
            continue
        if c["scope"] == "required":
            u["scope"] = "required"
        srcs = {p["value"] for p in u["properties"] if p["name"] == "devsecops:source"}
        if c["properties"][0]["value"] not in srcs:
            u["properties"].append(c["properties"][0])
        if not u.get("hashes") and c.get("hashes"):
            u["hashes"] = c["hashes"]
    components = sorted(uniq.values(), key=lambda c: c["purl"])
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "devsecops-kit sbom.py", "version": KIT_VERSION}]},
                     "component": {"type": "application", "name": root.name, "bom-ref": "root"},
                     "properties": [{"name": "devsecops:lockfiles", "value": json.dumps(sources)},
                                    {"name": "devsecops:parse_errors", "value": json.dumps(errors)}]},
        "components": components,
        "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in components if c["scope"] == "required"]}],
    }
    target.write_text(json.dumps(bom, indent=1), encoding="utf-8")
    req = sum(1 for c in components if c["scope"] == "required")
    print(f"sbom: {len(components)} components ({req} runtime) from {len(sources)} lockfile(s) -> "
          f"{target.relative_to(root).as_posix()}")
    if not sources:
        print("warning: no lockfiles found; SBOM is empty (unpinned dependencies cannot be inventoried reliably)")
    for e in errors:
        print(f"warning: {e}")


if __name__ == "__main__":
    main()
