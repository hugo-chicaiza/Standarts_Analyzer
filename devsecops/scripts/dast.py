#!/usr/bin/env python3
"""Passive DAST for running deployments, configured per project in .devsecops/config.json ("dast"). ON by default
(free tools); default target is the app on this machine (http://127.0.0.1:8000) — set your port in config.json.

  python dast.py [project]    -> .devsecops/out/dast.json (checks + ASVS verdicts) and dast-candidates.json (for the register)

Built-in checks (stdlib, no payloads — only GET/HEAD/OPTIONS/TRACE): security headers, cookie flags, CORS, exposed API
docs, TRACE, HTTP->HTTPS behaviour of API paths, TLS protocol versions, error-message leakage, Content-Type charset.
Optional OWASP ZAP baseline (passive) via Docker when "dast.zap.enabled" is true.

Safety rules (enforced, not advisory):
  * localhost targets run without ceremony (your own machine); REMOTE targets need authorized_by + authorized_on
  * targets with environment "production" are refused unless allow_production = true
  * never sends attack payloads; ZAP "api"/"full" (active) modes are refused for production targets
  * an unreachable target is reported as such, never as PASS
"""
import datetime as dt
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from scan import redact, safe_dir  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
UA = "devsecops-kit-dast/0.2 (passive)"
DOC_PATHS = ["/docs", "/redoc", "/openapi.json", "/api/docs", "/api/openapi.json", "/api/redoc", "/swagger",
             "/swagger-ui.html", "/swagger/index.html", "/v3/api-docs", "/graphql", "/actuator", "/metrics", "/debug"]
STACK_MARKERS = re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+|at [\w.$]+\([\w]+\.java:\d+\)|"
                           r"System\.\w+Exception|Microsoft\.\w+|SQLSTATE|ORA-\d{5}|psycopg2|pyodbc\.|sqlalchemy\.exc|"
                           r"Werkzeug Debugger|<b>Fatal error</b>|stack trace", re.I)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def request(url, method="GET", headers=None, timeout=10, follow=False):
    """-> dict(status, headers{lower}, set_cookies[], body[:4000]) or dict(error=...)."""
    h = {"User-Agent": UA, **(headers or {})}
    req = urllib.request.Request(url, method=method, headers=h)
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(NoRedirect)
    try:
        r = opener.open(req, timeout=timeout)
        status, hdrs, body = r.status, r.headers, r.read(4000)
    except urllib.error.HTTPError as e:
        status, hdrs, body = e.code, e.headers, (e.read(4000) if e.fp else b"")
    except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError, OSError) as e:
        return {"error": f"{type(e).__name__}: {getattr(e, 'reason', e)}"[:200]}
    return {"status": status, "headers": {k.lower(): v for k, v in hdrs.items()},
            "set_cookies": hdrs.get_all("Set-Cookie") or [], "body": body.decode("utf-8", "replace")}


def ev(method, url, resp, note=""):
    hdr = resp.get("headers") or {}
    keep = {k: hdr[k] for k in ("content-type", "cache-control", "strict-transport-security", "x-content-type-options",
                                "content-security-policy", "referrer-policy", "access-control-allow-origin",
                                "access-control-allow-credentials", "location", "server", "x-powered-by") if k in hdr}
    return {"request": f"{method} {url}", "status": resp.get("status"), "error": resp.get("error"),
            "headers": {k: redact(str(v))[:160] for k, v in keep.items()}, "note": note[:200], "retrieved_at": NOW}


class Dast:
    def __init__(self, root: Path):
        self.root = root
        cfg = json.loads((root / ".devsecops" / "config.json").read_text(encoding="utf-8")) if (root / ".devsecops" / "config.json").exists() else {}
        user = cfg.get("dast") if isinstance(cfg.get("dast"), dict) else {}
        # On by default (free tools). Default target = the app running on this machine; remote targets need authorization.
        self.d = {"enabled": True, "targets": [{"name": "local", "url": "http://127.0.0.1:8000", "environment": "local",
                                                "openapi": "/openapi.json", "paths": ["/", "/api/v1/"]}],
                  **user, "zap": {"enabled": True, "mode": "baseline", "image": "ghcr.io/zaproxy/zaproxy:stable",
                                  "max_minutes": 10, **(user.get("zap") if isinstance(user.get("zap"), dict) else {})}}
        self.timeout = int(self.d.get("request_timeout_seconds") or 10)
        env = self.d.get("auth_header_env") or ""
        self.auth = {}
        if env and os.environ.get(env):  # e.g. DAST_AUTH="Cookie: session=..." — value never written to outputs
            k, _, v = os.environ[env].partition(":")
            self.auth = {k.strip(): v.strip()}
        self.checks, self.cands, self.targets = [], [], []

    # ---------------------------------------------------------- gatekeeping
    def preflight(self) -> list:
        errs = []
        if not self.d.get("enabled"):
            errs.append("dast.enabled is false")
        if not isinstance(self.d.get("targets"), list) or not self.d["targets"]:
            errs.append("dast.targets is empty")
        return errs

    @staticmethod
    def is_local(t) -> bool:
        return (urllib.parse.urlparse(str(t.get("url", ""))).hostname or "") in ("localhost", "127.0.0.1", "::1")

    def authorized(self) -> str:
        """Remote targets need a recorded authorization; this machine (localhost) does not."""
        if not str(self.d.get("authorized_by", "")).strip():
            return "remote target needs dast.authorized_by (who authorized scanning it)"
        try:
            dt.date.fromisoformat(str(self.d.get("authorized_on", "")))
        except ValueError:
            return "remote target needs dast.authorized_on (ISO date YYYY-MM-DD)"
        return ""

    def allowed(self, t) -> str:
        u = urllib.parse.urlparse(str(t.get("url", "")))
        if u.scheme not in ("http", "https") or not u.netloc:
            return "url must be http(s)://host[:port]"
        if str(t.get("environment", "")).lower() == "production" and not self.d.get("allow_production"):
            return "production target refused (set dast.allow_production = true only with explicit authorization)"
        if not self.is_local(t):
            return self.authorized()
        return ""

    # ---------------------------------------------------------- recording
    def record(self, t, check, verdict, asvs, evidence, severity="medium", message=""):
        self.checks.append({"target": t["name"], "environment": t.get("environment", ""), "check": check,
                            "verdict": verdict, "asvs": asvs, "severity": severity, "message": message[:300],
                            "evidence": evidence})
        if verdict == "FAIL":
            self.cands.append({"tool": "dast-builtin", "rule": check, "severity": severity,
                               "file": f"dast:{t['name']}{urllib.parse.urlparse(evidence[0]['request'].split(' ', 1)[1]).path or '/'}",
                               "line": 0, "message": f"[{t['name']}/{t.get('environment')}] {message}"[:240],
                               "deterministic": False, "asvs": asvs})

    # ---------------------------------------------------------- built-in checks
    def run_target(self, t):
        base = t["url"].rstrip("/")
        env = str(t.get("environment", "")).lower()
        https = base.startswith("https://")
        paths = t.get("paths") or ["/"]
        api_paths = [p for p in paths if "/api" in p] or paths
        root = request(base + paths[0], headers=self.auth, timeout=self.timeout)
        if "error" in root:
            self.targets.append({**t, "status": "unreachable", "error": root["error"]})
            return
        self.targets.append({**t, "status": "reachable"})
        responses = [(base + p, request(base + p, headers=self.auth, timeout=self.timeout)) for p in paths]
        responses = [(u, r) for u, r in responses if "error" not in r]

        def all_have(pred, header):
            missing = [u for u, r in responses if not pred(r["headers"].get(header, ""))]
            return missing

        # 3.4.4 nosniff
        miss = all_have(lambda v: v.lower() == "nosniff", "x-content-type-options")
        self.record(t, "x-content-type-options", "FAIL" if miss else "PASS", ["3.4.4"],
                    [ev("GET", u, r) for u, r in responses[:3]], "low", f"missing 'X-Content-Type-Options: nosniff' on {len(miss)} response(s)")
        # 14.3.2 no-store on API responses
        api_resps = [(u, r) for u, r in responses if any(p in u for p in api_paths)]
        miss = [u for u, r in api_resps if "no-store" not in r["headers"].get("cache-control", "").lower()]
        if api_resps:
            self.record(t, "cache-control-no-store", "FAIL" if miss else "PASS", ["14.3.2"],
                        [ev("GET", u, r) for u, r in api_resps[:3]], "medium", f"API responses without 'Cache-Control: no-store': {', '.join(miss)[:200]}")
        # 4.1.1 content-type with charset on bodies
        bad = [u for u, r in responses if r["body"] and ("content-type" not in r["headers"] or
               ("charset" not in r["headers"]["content-type"].lower() and "json" not in r["headers"]["content-type"].lower()))]
        self.record(t, "content-type-charset", "FAIL" if bad else "PASS", ["4.1.1"], [ev("GET", u, r) for u, r in responses[:3]],
                    "low", f"responses without Content-Type/charset: {', '.join(bad)[:200]}")
        # 3.4.3 / 3.4.6 / 3.4.5 on HTML responses
        html = [(u, r) for u, r in responses if "text/html" in r["headers"].get("content-type", "")]
        if html:
            csp_missing = [u for u, r in html if not r["headers"].get("content-security-policy")]
            fa_missing = [u for u, r in html if "frame-ancestors" not in r["headers"].get("content-security-policy", "")]
            ref_missing = [u for u, r in html if not r["headers"].get("referrer-policy")]
            e = [ev("GET", u, r) for u, r in html[:3]]
            self.record(t, "csp", "FAIL" if csp_missing else "PASS", ["3.4.3"], e, "medium", "HTML responses without Content-Security-Policy")
            self.record(t, "csp-frame-ancestors", "FAIL" if fa_missing else "PASS", ["3.4.6"], e, "medium", "CSP lacks frame-ancestors (clickjacking)")
            self.record(t, "referrer-policy", "FAIL" if ref_missing else "PASS", ["3.4.5"], e, "low", "HTML responses without Referrer-Policy")
        # 3.4.1 HSTS (only meaningful over HTTPS)
        if https:
            bad = []
            for u, r in responses:
                m = re.search(r"max-age=(\d+)", r["headers"].get("strict-transport-security", ""))
                if not m or int(m.group(1)) < 31536000 or "includesubdomains" not in r["headers"].get("strict-transport-security", "").lower():
                    bad.append(u)
            self.record(t, "hsts", "FAIL" if bad else "PASS", ["3.4.1"], [ev("GET", u, r) for u, r in responses[:3]], "medium",
                        "HSTS missing, max-age < 1 year, or no includeSubDomains")
        else:
            self.record(t, "hsts", "NOT_VERIFIABLE", ["3.4.1"], [ev("GET", base, root, "plain HTTP target")], "info",
                        "HSTS can only be verified on the HTTPS deployment (edge/staging target)")
        # 3.3.x cookies
        cookies = [(u, c) for u, r in responses for c in r["set_cookies"]]
        if cookies:
            for check, asvs, pred, msg in (
                    ("cookie-secure", ["3.3.1"], lambda c: "; secure" in c.lower() and re.match(r"(__Host-|__Secure-)", c), "cookie without Secure or without __Host-/__Secure- prefix"),
                    ("cookie-httponly", ["3.3.4"], lambda c: "httponly" in c.lower(), "cookie without HttpOnly"),
                    ("cookie-samesite", ["3.3.2"], lambda c: "samesite=" in c.lower(), "cookie without SameSite"),
                    ("cookie-host-prefix", ["3.3.3"], lambda c: c.startswith("__Host-"), "cookie without __Host- prefix")):
                bad = [c.split("=", 1)[0] for u, c in cookies if not pred(c)]
                self.record(t, check, "FAIL" if bad else "PASS", asvs,
                            [{"request": f"GET {u}", "set_cookie": redact(re.sub(r"=([^;]{4})[^;]*", r"=\1****", c, 1))[:160], "retrieved_at": NOW} for u, c in cookies[:3]],
                            "medium", f"{msg}: {', '.join(sorted(set(bad)))}")
        # 3.4.2 CORS with a foreign Origin
        u = base + api_paths[0]
        r = request(u, headers={**self.auth, "Origin": "https://dast-probe.invalid"}, timeout=self.timeout)
        if "error" not in r:
            acao, acac = r["headers"].get("access-control-allow-origin", ""), r["headers"].get("access-control-allow-credentials", "")
            bad = acao == "https://dast-probe.invalid" or (acao == "*" and acac.lower() == "true")
            self.record(t, "cors-origin", "FAIL" if bad else "PASS", ["3.4.2"], [ev("GET Origin:https://dast-probe.invalid", u, r)],
                        "high" if bad and acac.lower() == "true" else "medium", f"CORS reflects an arbitrary Origin (ACAO={acao}, credentials={acac})")
        # 13.4.5 exposed docs/monitoring
        exposed = []
        for p in DOC_PATHS + ([t["openapi"]] if t.get("openapi") else []):
            rr = request(base + p, headers=self.auth, timeout=self.timeout)
            if rr.get("status") == 200:
                exposed.append((base + p, rr))
        intended = env in ("local", "development", "dev")
        self.record(t, "exposed-api-docs", "FAIL" if exposed and not intended else "PASS" if not exposed else "NOT_VERIFIABLE", ["13.4.5"],
                    [ev("GET", u2, rr) for u2, rr in exposed[:4]] or [ev("GET", base + DOC_PATHS[0], {"status": "not 200"})],
                    "medium", f"documentation/monitoring endpoints reachable: {', '.join(x for x, _ in exposed)[:200]}"
                    + (" (local/dev target: confirm they are disabled in production)" if intended and exposed else ""))
        # 13.4.4 TRACE
        rr = request(base + paths[0], method="TRACE", headers=self.auth, timeout=self.timeout)
        if "error" not in rr:
            self.record(t, "http-trace", "FAIL" if rr["status"] == 200 else "PASS", ["13.4.4"], [ev("TRACE", base + paths[0], rr)], "low",
                        "HTTP TRACE is enabled")
        # 16.5.1 error leakage (nonexistent path + malformed JSON body via HEAD/GET only: just a 404 probe)
        probe = base + "/__devsecops_probe_404__"
        rr = request(probe, headers=self.auth, timeout=self.timeout)
        if "error" not in rr:
            leak = STACK_MARKERS.search(rr["body"])
            self.record(t, "error-leakage", "FAIL" if leak else "PASS", ["16.5.1"], [ev("GET", probe, rr, leak.group(0) if leak else "")],
                        "medium", "error response exposes internal details (stack trace / SQL / framework internals)")
        # 4.1.2 API paths over plain HTTP must not transparently redirect
        if https:
            hu = "http://" + base.split("://", 1)[1] + api_paths[0]
            rr = request(hu, headers=self.auth, timeout=self.timeout)
            redirected = "error" not in rr and 300 <= rr["status"] < 400
            self.record(t, "api-http-redirect", "FAIL" if redirected else "PASS", ["4.1.2"], [ev("GET", hu, rr)], "low",
                        "API endpoint transparently redirects HTTP to HTTPS")
            self.tls_check(t, base)

    def tls_check(self, t, base):
        host = urllib.parse.urlparse(base).hostname
        port = urllib.parse.urlparse(base).port or 443
        weak, results, untestable = [], {}, 0
        for name, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                ctx.minimum_version = ctx.maximum_version = ver
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                results[name] = "cannot be tested from this machine (local OpenSSL lacks it)"
                untestable += 1
                continue
            try:
                with socket.create_connection((host, port), timeout=self.timeout) as s, ctx.wrap_socket(s, server_hostname=host):
                    weak.append(name)
                    results[name] = "accepted by server"
            except ssl.SSLError as e:
                if "NO_PROTOCOLS_AVAILABLE" in str(e) or "UNSUPPORTED_PROTOCOL" in str(e) and "alert" not in str(e).lower():
                    results[name] = "cannot be tested from this machine (local OpenSSL refused it)"
                    untestable += 1
                else:
                    results[name] = "refused by server"
            except OSError as e:
                results[name] = f"connection error ({type(e).__name__})"
                untestable += 1
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
                results["negotiated"] = ss.version()
        except (ssl.SSLError, OSError) as e:
            results["negotiated"] = f"error: {type(e).__name__}"
        verdict = "FAIL" if weak else ("NOT_VERIFIABLE" if untestable else "PASS")
        self.record(t, "tls-versions", verdict, ["12.1.1"], [{"request": f"TLS handshake {host}:{port}", "result": results, "retrieved_at": NOW}],
                    "high" if weak else "info", f"legacy TLS accepted: {', '.join(weak)}" if weak else "only TLS 1.2+ accepted")

    # ---------------------------------------------------------- ZAP (optional)
    def run_zap(self, t, out: Path):
        z = self.d.get("zap") if isinstance(self.d.get("zap"), dict) else {}
        if not z.get("enabled"):
            return
        mode = z.get("mode", "baseline")
        if mode != "baseline" and str(t.get("environment", "")).lower() == "production":
            self.targets[-1]["zap"] = "refused: active ZAP modes are never run against production"
            return
        docker = shutil.which("docker")
        if not docker:
            self.targets[-1]["zap"] = "docker not installed"
            return
        url = re.sub(r"//(localhost|127\.0\.0\.1)", "//host.docker.internal", t["url"])
        script = {"baseline": "zap-baseline.py", "api": "zap-api-scan.py", "full": "zap-full-scan.py"}.get(mode, "zap-baseline.py")
        rep = f"zap-{re.sub(r'[^\w-]', '_', t['name'])}.json"
        args = [docker, "run", "--rm", "-v", f"{out}:/zap/wrk:rw", z.get("image", "ghcr.io/zaproxy/zaproxy:stable"), script,
                "-t", (url.rstrip("/") + t["openapi"]) if mode == "api" and t.get("openapi") else url, "-J", rep,
                "-m", str(int(z.get("max_minutes", 10))), "-I"]
        if mode == "api":
            args += ["-f", "openapi"]
        try:
            subprocess.run(args, capture_output=True, text=True, timeout=60 * (int(z.get("max_minutes", 10)) + 10))
        except (OSError, subprocess.TimeoutExpired) as e:
            self.targets[-1]["zap"] = f"failed: {e}"[:200]
            return
        p = out / rep
        if not p.exists():
            self.targets[-1]["zap"] = "not run: no report produced — is Docker Desktop running? (pipeline continues)"
            return
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        n = 0
        for site in data.get("site", []):
            for a in site.get("alerts", []):
                sev = {"3": "high", "2": "medium", "1": "low", "0": "info"}.get(str(a.get("riskcode")), "low")
                inst = (a.get("instances") or [{}])[0]
                self.cands.append({"tool": "zap", "rule": f"zap-{a.get('pluginid')}", "severity": sev,
                                   "file": f"dast:{t['name']}{urllib.parse.urlparse(inst.get('uri', '')).path or '/'}", "line": 0,
                                   "message": redact(f"[{t['name']}] {a.get('name')}: {inst.get('uri', '')} {inst.get('evidence', '')}")[:240],
                                   "deterministic": False})
                n += 1
        self.targets[-1]["zap"] = f"{mode}: {n} alerts"


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    d = Dast(root)
    out = safe_dir(root / ".devsecops" / "out", root)
    errs = d.preflight()
    if errs:
        result = {"status": "not_run", "reasons": errs, "generated": NOW, "targets": [], "checks": [], "asvs": {}}
        (out / "dast.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        (out / "dast-candidates.json").write_text("[]", encoding="utf-8")
        print("dast: not run — " + "; ".join(errs))
        return
    for t in d.d["targets"]:
        t = {"name": "target", "environment": "", **t}
        why = d.allowed(t)
        if why:
            d.targets.append({**t, "status": f"refused: {why}"})
            continue
        d.run_target(t)
        if d.targets and d.targets[-1].get("status") == "reachable":
            d.run_zap(t, out)
    # ASVS verdict per requirement: FAIL on any target wins; PASS needs at least one reachable PASS
    asvs = {}
    for c in d.checks:
        for i in c["asvs"]:
            cur = asvs.get(i)
            if c["verdict"] == "FAIL" or cur is None or (cur["verdict"] == "NOT_VERIFIABLE" and c["verdict"] == "PASS"):
                asvs[i] = {"verdict": c["verdict"], "check": c["check"], "target": c["target"], "message": c["message"],
                           "evidence": c["evidence"][:2]}
    for i, c in enumerate(d.cands, 1):
        c["cid"] = f"DA-{i:03d}"
        c["fp"] = f"dast-{c['rule']}-{c['file']}"[:60]
    totals = {k: sum(1 for c in d.checks if c["verdict"] == k) for k in ("PASS", "FAIL", "NOT_VERIFIABLE")}
    result = {"status": "run", "generated": NOW, "authorized_by": d.d.get("authorized_by"), "authorized_on": d.d.get("authorized_on"),
              "targets": [{k: v for k, v in t.items() if k in ("name", "url", "environment", "status", "error", "zap")} for t in d.targets],
              "totals": totals, "checks": d.checks, "asvs": asvs}
    (out / "dast.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    (out / "dast-candidates.json").write_text(json.dumps(d.cands, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"dast: {len(d.targets)} target(s) · {', '.join(f'{t['name']}={t['status']}' for t in d.targets)} · "
          f"{totals['PASS']} PASS · {totals['FAIL']} FAIL · {totals['NOT_VERIFIABLE']} not verifiable · {len(d.cands)} candidates")


if __name__ == "__main__":
    main()
