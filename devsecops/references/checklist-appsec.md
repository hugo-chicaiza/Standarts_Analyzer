# AppSec checklist (load sections on demand)

Use as a prompt for what to look at, not as a box-ticking list. Skip sections that don't apply to the stack.

## Access control (OWASP A01:2025; API1, API3, API5:2023)
- Every route: authn dependency present? Public routes intentional and listed?
- Object-level: every client-supplied ID (path, query, body, header) checked against caller's ownership/tenant/scope **server-side**.
- Function-level: admin/supervisor endpoints check role, not just authentication. Role from verified token/DB, not request body.
- Mass assignment: request models that bind fields like `role`, `owner_id`, `status`, `balance`, `is_admin`.
- Approval flows: self-approval, approver == requester, approval skipped by calling the final step directly.

## Business logic (A06:2025 Insecure Design; API6:2023 sensitive business flows)
- Check-then-act on shared state (balance, stock, quota, limits) without row lock / atomic update / unique constraint → race.
- Idempotency: retried/duplicated POST creates duplicate effects? Idempotency key scoped per user and stored atomically?
- Amounts: negative, zero, huge, precision/rounding (floats for money), currency mismatch.
- State machine: transitions validated server-side; terminal states immutable; reversal references original.
- Multi-store writes without transaction/outbox → partial effects.
- Time: TOCTOU, expired offers/tokens still accepted, timezone boundaries.

## Injection and input handling (A05:2025; API7:2023 for SSRF)
- SQL/NoSQL built with f-strings/concatenation/`format`, raw `text()`/`execute()` with interpolation, dynamic ORDER BY/column names.
- OS command execution with user input; `shell=True`.
- Template injection, XSS sinks (`dangerouslySetInnerHTML`, `innerHTML`, `v-html`), unsafe markdown rendering.
- Deserialization (`pickle`, `yaml.load` unsafe, Java/.NET serializers), XML external entities.
- Path traversal in file read/write/download; zip slip on extraction.
- SSRF: server fetches a user-influenced URL; check scheme/host allowlist and redirect following.
- File upload: type/size checks, storage location, served with correct content-type.

## Authentication and tokens (A07:2025; API2:2023)
- JWT: signature verified, algorithm pinned (no `none`/HS-RS confusion), `iss`, `aud`, `exp`, `nbf` validated; keys from trusted JWKS.
- Sessions/cookies: `HttpOnly`, `Secure`, `SameSite`; rotation on login; logout invalidates server-side.
- Password handling (if local): slow hash (argon2/bcrypt/scrypt), no plaintext, rate limiting/lockout.
- Brute-force/enumeration on login, reset, OTP endpoints.

## Data protection and crypto (A04:2025, A09:2025)
- Responses return only needed fields (no internal IDs/flags/hashes); list endpoints paginated and bounded.
- Errors: no stack traces, SQL, or internal paths to clients; consistent error format.
- Logs: no tokens, passwords, full card/ID numbers, full request bodies on sensitive routes.
- Crypto: standard libraries, no custom crypto, no ECB, random from CSPRNG, TLS verification not disabled.
- Frontend: no secrets in bundles/env exposed to client; tokens not in `localStorage` when avoidable; sensitive data not in URLs.

## Abuse and availability (API4, API6:2023)
- Rate limits on auth, expensive, and money-moving endpoints; request size/body limits; regex DoS; unbounded queries.

## Audit
- Security-relevant and financial actions write an audit record (actor, action, target, time, outcome, correlation id) that the actor cannot alter.

## Exceptional conditions (A10:2025)
- Security checks that fail open on exceptions (try/except returning success, default-allow on error).
- Swallowed exceptions in auth, payment, or state-transition code; partial state left after an error.
- Error paths that skip audit logging or leak internals.

## Third-party APIs (API10:2023 Unsafe Consumption of APIs)
- Data from partner/third-party APIs validated like user input; TLS verified; timeouts and size limits set.
- Redirects from third parties not followed blindly; webhook payloads authenticated (signature) and replay-protected.

## LLM / AI features in the target (OWASP Top 10 for LLM Applications 2025; NIST SP 800-218A)
- Prompt injection from user or retrieved content reaching tools with side effects; output used in SQL/HTML/shell.
- Model/tool permissions least-privilege; secrets or PII in prompts/logs; system prompt leakage; unbounded consumption.
