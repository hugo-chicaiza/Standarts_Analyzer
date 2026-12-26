# Applicability map (feature → ASVS sections)

This file is NOT part of the ASVS text. It is a triage aid written for this library: it maps observable application characteristics to the ASVS sections they activate, so an evaluator can decide which sections to read in full. When in doubt, include the section and judge requirement by requirement.

Section scope text (in each chapter file) is authoritative; this map only tells you where to look.

## Always applicable (any application)

| Sections | Why |
|---|---|
| V1.1, V1.2, V1.3, V1.5 | Any app that processes untrusted input |
| V2.1, V2.2, V2.3 | Any app with input validation or business flows |
| V8.1, V8.2, V8.3 | Any app with more than one kind of user/consumer or protected data |
| V11.1, V11.2, V11.3, V11.4, V11.5 | Any app that uses crypto, random values or hashing (almost all) |
| V12.1, V12.2 | Any app exposed over the network |
| V13.1, V13.2, V13.3, V13.4 | Any deployed app (config, secrets, info leakage) |
| V14.1, V14.2 | Any app holding data that could be sensitive |
| V15.1, V15.2, V15.3 | Any app with code and dependencies |
| V16.1–V16.5 | Any app (logging and error handling) |

## Activated by characteristics

| If the application… | Read sections | Usually skip if not |
|---|---|---|
| Has a browser UI (HTML/JS served to browsers) | V3.2, V3.4, V3.5, V3.7, V14.3 | Pure API / CLI / backend worker |
| Uses cookies | V3.3 | No cookies at all |
| Loads scripts/styles from third-party hosts (CDN) | V3.6 | — |
| Exposes an HTTP API (REST/JSON/XML) | V4.1, V4.2 | — |
| Exposes GraphQL | V4.3 | No GraphQL |
| Uses WebSockets | V4.4 | No WebSockets |
| Accepts file uploads | V5.1, V5.2, V5.3 | No uploads |
| Decompresses archives (zip, gz, docx…) | V5.2 (5.2.3, 5.2.5), V5.3 (5.3.3) | — |
| Serves files for download | V5.4 | — |
| Builds file paths from any external input | V5.3 (5.3.2) | — |
| Has its own login (passwords) | V6.1, V6.2, V6.3, V6.4 | Auth fully delegated to an IdP |
| Offers MFA / OTP / SMS / push / email codes | V6.5, V6.6 | No MFA |
| Uses hardware keys / smart cards / FIDO / passkeys | V6.7 | — |
| Delegates login to an IdP (SSO, "Login with…", SAML) | V6.8, V7.6 | — |
| Maintains user sessions (stateful or token-based) | V7.1–V7.5 | Stateless machine-to-machine only |
| Has admin interfaces or is multi-tenant | V8.4 | — |
| Issues or accepts JWTs / signed self-contained tokens | V9.1, V9.2 | No such tokens |
| Is an OAuth client (calls APIs with access tokens) | V10.1, V10.2 | — |
| Is an API accepting OAuth access tokens (resource server) | V10.1, V10.3 | — |
| Runs its own OAuth authorization server | V10.1, V10.4, V10.7 | Uses a hosted IdP (then only check its config) |
| Is an OIDC relying party | V10.5 (+ V10.2) | — |
| Is an OpenID Provider | V10.6 (+ V10.4) | — |
| Uses public-key crypto (signing, key exchange) | V11.6 | — |
| Requires protection of data in memory / confidential computing | V11.7 | Rarely relevant below L3 |
| Talks to internal services, DBs, queues (service-to-service) | V12.3 | Single process, no backend links |
| Is written in a memory-unsafe language or calls native code | V1.4 | Managed languages only |
| Has concurrency on shared state (threads, async jobs, race-prone flows like payments/stock) | V15.4 | — |
| Needs anti-automation (sign-up, login, checkout, scraping-sensitive endpoints) | V2.4 | — |
| Runs its own TURN server | V17.1 | — |
| Runs its own WebRTC media servers (SFU/MCU/recording) | V17.2 | Peer-to-peer only (excluded by ASVS) |
| Runs its own WebRTC signaling server | V17.3 | — |
| Is a high-assurance app (L3 target) | V3.1 and all [L3] items in activated sections | — |
