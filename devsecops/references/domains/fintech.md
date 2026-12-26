# Domain profile: fintech (banking, cooperatives, payments, lending, wallets)

## 1. Adversaries & motivation
- External fraudsters: account takeover, payment/transfer fraud, synthetic identities, card testing.
- Malicious or coerced insiders (tellers, operators, admins): unauthorized transfers, self-approval, data sale.
- Organized crime: money laundering through legitimate flows; mule accounts.
- Opportunistic attackers: credential stuffing, API abuse, scraping of customer data.

## 2. Crown jewels
Balances and ledger entries · transaction instructions · customer identity (KYC/PII) · card data · credit decisions ·
credentials, signing keys, JWTs · audit trail · employee roles and approval rights.

## 3. Invariants that must hold (verify each against code; do not invent the business rule)
- Double-entry: every posted journal balances (debits = credits per currency); posted entries are immutable;
  corrections only via reversal/adjustment entries traceable to the original.
- No operation is posted twice (idempotency key per actor, stored atomically with the effect).
- A failed operation leaves no partial financial effect (single transaction boundary, or saga/outbox with compensation).
- Funds/limit checks and the debit happen atomically (row lock, conditional update, or constraint) — no check-then-act.
- Amounts use exact decimal types; currency, precision, rounding and FX rules are explicit; no floats for money.
- Customer ≠ login identity ≠ account ≠ card: ownership is resolved server-side for every object access.
- Maker-checker: the approver of a high-impact action is never its initiator; approval cannot be bypassed by calling
  the final step directly.
- Balance concepts (ledger, available, holds, pending) are distinct and their semantics are owner-approved.
- Operational accounts/cash custody reconcile to the general ledger; they are not a substitute for it.
- Credit decisions are reproducible: versioned inputs, policy/model version, outputs, timestamps, audit history.

## 4. Priority abuse cases (what scanners miss)
- Change an account/customer/card ID in a request to act on someone else's object (BOLA).
- Replay or double-submit a transfer; race two withdrawals against one balance.
- Negative, zero, huge or high-precision amounts; currency mismatch; rounding exploitation (salami).
- Reverse a transaction twice, or reverse then re-post; reversal without reference to original.
- Teller invokes supervisor/admin endpoints; role taken from request body or unverified token claim.
- Modify limits/fees/product parameters through catalogue/admin endpoints to change transaction behavior.
- Cross-database dual writes (e.g. business DB + security DB) leaving inconsistent state.
- Exports, logs or backups leaking PII/financial data; full PAN/ID numbers in logs.

## 5. Severity calibration
- Critical: unauthorized movement or creation of value; ledger integrity break; bulk customer data exposure;
  authentication bypass on financial endpoints.
- High: single-customer cross-account access; approval/segregation-of-duty bypass; duplicate posting possible;
  missing audit on financial or role changes.
- Medium: limit checks bypassable only under unusual conditions; sensitive data in internal logs.

## 6. Standards to consider (confirm applicability first)
PCI DSS v4.x (if card data is stored/processed/transmitted) · ISO 20022 (payment messaging) · ISO 13616 IBAN ·
ISO 17442 LEI · IFRS 9 (credit impairment) · local banking/cooperative regulator and data-protection law ·
FFIEC/EBA ICT guidelines · OWASP ASVS L2–L3. Never claim compliance from terminology alone.

## 7. Questions for the owner
Account types and balance definitions · transaction lifecycle and reversal policy · limits and authorization
thresholds · role catalogue and SoD matrix · which operations need maker-checker · currency/rounding/FX rules ·
whether a GL exists and how it is posted · cross-database consistency strategy · PCI scope · retention periods.
