# Domain profile: media & streaming (video/audio platforms, live events, content distribution)

## 1. Adversaries & motivation
Pirates and restreamers (content theft, especially live events) · credential stuffers and account resellers ·
payment/promotion fraudsters · bot operators (fake views, scraping) · DDoS during high-profile events.

## 2. Crown jewels
Premium/pre-release content and DRM keys · user accounts and payment methods · entitlements/subscriptions ·
recommendation and analytics data · CDN origin and signing keys · availability during peak events.

## 3. Invariants that must hold
- Playback requires a valid, server-checked entitlement for that user, title, region, device and time window.
- Stream URLs/tokens are short-lived, signed, bound to session/device where feasible, and not reusable at scale.
- DRM license issuance enforces entitlement and concurrent-stream limits server-side.
- Origin storage is never publicly reachable; only the CDN with signed requests can fetch.
- Account sharing / concurrent-stream policy is enforced server-side, not by the client app.
- Free trials and promo codes cannot be farmed (per identity/payment instrument limits).

## 4. Priority abuse cases
Manifest/segment URLs fetched without entitlement · token reuse across users/regions (geo-block bypass) · license
server granting keys without entitlement checks · client-side-only paywalls · enumeration of unreleased content IDs ·
credential stuffing and session hijacking · promo/trial abuse · API scraping of catalog and user data · admin/CMS
endpoints exposed publicly · origin bucket listing.

## 5. Severity calibration
- Critical: mass content theft path (DRM key or origin exposure, entitlement bypass at scale); account takeover at
  scale; payment data exposure.
- High: single-title entitlement bypass; geo-restriction bypass for licensed content; unreleased content leak.
- Medium: concurrent-stream limit bypass; scraping of non-sensitive catalog data.

## 6. Standards to consider
Studio/MovieLabs content security requirements (ECP, if contracted) · DRM vendor (Widevine/PlayReady/FairPlay)
robustness rules · PCI DSS (payments) · privacy law for viewing history · OWASP ASVS L2, API Security Top 10.

## 7. Questions for the owner
Content licensing restrictions (regions, windows) · DRM levels required by contracts · concurrent-stream policy ·
live-event peak load and DDoS strategy · who can access the CMS and origin.
