# Domain profile: e-commerce & marketplaces

## 1. Adversaries & motivation
Payment fraudsters (stolen cards, card testing) · promotion/coupon abusers · account takeover for stored value and
loyalty points · scalper bots · malicious sellers (marketplaces) · Magecart-style skimming via third-party scripts.

## 2. Crown jewels
Checkout and payment flow · prices, discounts, inventory · customer accounts, addresses, stored value/points ·
order and refund workflow · seller payouts · third-party scripts on payment pages.

## 3. Invariants that must hold
- The server computes prices, taxes, discounts and totals; client-supplied prices/totals are ignored.
- Coupons/promotions enforce usage limits atomically (per user, per order, global).
- Refunds never exceed the captured amount and go to the original instrument; refunds require order ownership.
- Inventory reservation is atomic (no overselling under concurrency).
- Order state transitions are server-validated (cannot ship unpaid, cannot refund twice).
- Payment pages load only allow-listed, integrity-checked scripts (CSP + SRI).
- Seller payouts change only through verified, audited flows.

## 4. Priority abuse cases
Price/quantity tampering (negative quantities, decimal quantities) · coupon stacking and race-condition reuse ·
refund to a different instrument · order ID enumeration (BOLA) exposing addresses · gift card brute force ·
card-testing via unthrottled payment attempts · inventory hoarding bots · seller changing payout account without
re-verification · third-party script injection on checkout.

## 5. Severity calibration
- Critical: arbitrary price/total manipulation; payment data skimming path; refund/payout to attacker.
- High: coupon/points abuse at scale; cross-customer order/PII access; account takeover path.
- Medium: overselling under concurrency; card-testing without rate limits.

## 6. Standards to consider
PCI DSS v4.x (incl. 6.4.3 / 11.6.1 for payment-page scripts) · PSD2/SCA (EU) · consumer-protection and privacy law ·
OWASP ASVS L2, Automated Threats to Web Applications (OAT).

## 7. Questions for the owner
Payment provider integration model (hosted fields/redirect vs direct) · refund policy · promotion rules ·
marketplace seller verification · fraud tooling in place.
