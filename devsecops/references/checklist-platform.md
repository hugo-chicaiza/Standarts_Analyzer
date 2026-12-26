# Platform checklist (load sections on demand)

## Dependencies / supply chain (A03:2025 Software Supply Chain Failures)
- Lockfiles present and committed; versions pinned for production.
- Known CVEs: runtime vs dev dependency; vulnerable function reachable?; fixed version available? Group by package.
- Unmaintained/abandoned packages, typosquat-looking names, install scripts, packages from non-default registries.
- Third-party CI actions/images pinned to digest/SHA; minimal permissions.

## Secrets
- Hardcoded credentials, keys, tokens, connection strings in code, config, tests, notebooks, Dockerfiles, CI files.
- `.env` and key files git-ignored; `.env.example` contains placeholders only.
- If a real secret was ever committed: rotation required (deletion doesn't invalidate it).
- Secrets passed via build args or baked into images/frontend bundles.

## Configuration
- Debug mode, verbose errors, dev CORS (`*` with credentials), permissive hosts in production config.
- Security headers (CSP, HSTS, X-Content-Type-Options, frame-ancestors) for browser-facing apps.
- Cookie flags; TLS enforced; certificate verification never disabled.
- Environment separation: dev/test/prod configs and credentials distinct.

## Containers
- Base image pinned (tag+digest), minimal/distroless where feasible, recently patched.
- Runs as non-root; no `--privileged`; read-only FS where feasible; no Docker socket mount.
- No secrets in layers/ENV/ARG; `.dockerignore` excludes `.env`, `.git`, keys.
- Healthcheck and resource limits defined (compose/k8s).

## IaC / cloud
- Public buckets/DBs/ports; security groups `0.0.0.0/0` on admin ports.
- IAM wildcards (`*:*`), long-lived keys, over-privileged service identities.
- Encryption at rest/in transit; backups; logging/audit enabled.

## CI/CD
- Pipeline tokens least-privilege; secrets masked; no secrets printed.
- Untrusted input (PR titles, branch names, issue bodies) interpolated into shell steps.
- Workflows triggered by forks with secret access (`pull_request_target` pattern).
- Security gates: tests, SAST, dependency, secret scan; do they block or only report?
- Who can deploy to production; approvals; protected environments.

## Operations
- Centralized logs with security events; alerting on auth failures/privilege changes.
- Backup + tested restore; incident response contact; vulnerability triage owner.

## Build integrity & provenance (SLSA v1.x, OpenSSF Scorecard)
- SBOM generated per release (CycloneDX/SPDX) with the CISA minimum elements; VEX for non-exploitable CVEs.
- Builds run on ephemeral CI runners from committed definitions; artifacts signed (Sigstore/cosign or org PKI) with provenance.
- Branch protection, required review, no direct pushes to release branches; signed tags/releases.
- Known-exploited CVEs (CISA KEV) and EPSS used to prioritize dependency fixes.
