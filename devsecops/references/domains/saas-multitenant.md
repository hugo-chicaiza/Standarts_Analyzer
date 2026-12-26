# Domain profile: multi-tenant SaaS (B2B platforms, internal tools exposed to customers)

## 1. Adversaries & motivation
A paying tenant attacking other tenants · compromised customer admin accounts · insiders/support staff ·
attackers abusing integrations, webhooks and API keys · bots abusing free tiers.

## 2. Crown jewels
Tenant data isolation · customer API keys/OAuth tokens to third parties · SSO/SCIM configuration · billing ·
support/impersonation tooling · audit logs customers rely on.

## 3. Invariants that must hold
- Every query is scoped by tenant, derived from the authenticated session — never from a client-supplied tenant ID.
- Tenant isolation holds in caches, search indexes, file storage, queues, background jobs and analytics too.
- Support impersonation is explicit, time-bound, approved and visible to the customer in their audit log.
- Customer admins cannot escalate beyond their tenant (role/permission edits are tenant-scoped).
- Webhooks and outbound integrations cannot reach internal networks (SSRF) and are signed.
- API keys are hashed at rest, scoped, rotatable, and attributable in audit logs.

## 4. Priority abuse cases
Tenant ID swap in path/body/header · shared cache keys without tenant prefix · search returning other tenants'
documents · background job processing with the wrong tenant context · signed-URL reuse across tenants · SSRF via
webhook URLs or file imports · SSO misconfiguration (account linking by unverified email) · SCIM de-provisioning
gaps · mass assignment of `tenant_id`/`role` · export endpoints without pagination limits.

## 5. Severity calibration
- Critical: any cross-tenant data read/write; auth bypass; SSRF to cloud metadata; secrets of integrations exposed.
- High: privilege escalation within a tenant to owner/admin; impersonation without audit.
- Medium: tenant-internal authorization gaps between low-privilege roles; missing rate limits on costly endpoints.

## 6. Standards to consider
SOC 2 (Security, Availability, Confidentiality) · ISO/IEC 27001 + 27017/27018 · CSA CCM · GDPR (processor duties) ·
OWASP ASVS L2, API Security Top 10.

## 7. Questions for the owner
Isolation model (shared DB with tenant column / schema per tenant / DB per tenant) · impersonation policy ·
data residency commitments · SLA and RPO/RTO · enterprise customers' contractual security requirements.
