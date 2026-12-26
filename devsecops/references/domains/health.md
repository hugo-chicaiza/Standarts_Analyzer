# Domain profile: healthcare (EHR, telehealth, medical devices, health data platforms)

## 1. Adversaries & motivation
Ransomware groups (availability of care) · data thieves (medical records sell high) · insiders snooping on patients
(celebrities, relatives) · fraud (billing, prescriptions) · attackers targeting connected medical devices.

## 2. Crown jewels
PHI/medical records · prescriptions and orders · device control and dosage parameters · clinical decision data ·
identity documents and insurance data · audit logs of record access · availability of clinical systems.

## 3. Invariants that must hold
- Access to a patient record requires a treatment/care relationship or an audited break-glass with justification.
- Every read of PHI is audited (who, which patient, when, why), and the log is tamper-evident and reviewable.
- Orders, prescriptions and dosage changes are authenticated, authorized, and cannot be silently altered.
- Patient identity matching is reliable; records are never merged/split without audit and review.
- Minimum necessary: APIs return only the fields the role needs; exports are controlled and logged.
- Clinical availability: degraded modes and backups exist; ransomware recovery is tested.
- Device commands are authenticated and range-checked; safety limits are enforced in the device, not only in the UI.

## 4. Priority abuse cases
Enumerate patient IDs (BOLA) · staff accessing records outside their care team · break-glass abuse without review ·
PHI in logs, analytics, URLs, crash reports, or AI prompts · insecure FHIR/HL7 endpoints and SMART scopes ·
over-broad OAuth scopes for third-party apps · manipulated dosage/order values · weak de-identification.

## 5. Severity calibration
- Critical: bulk PHI exposure; tampering with orders/dosage/device control; ransomware-enabling RCE.
- High: single-patient unauthorized access; missing access audit; break-glass without logging.
- Medium: PHI in internal logs; excessive fields in API responses to authorized users.

## 6. Standards to consider
HIPAA Security & Privacy Rules (US) · GDPR Art. 9 (EU) · local health-data law · HL7 FHIR security & SMART on FHIR ·
FDA premarket cybersecurity guidance and IEC 62304 / IEC 81001-5-1 (devices) · ISO 27799 · HITRUST.

## 7. Questions for the owner
Care-relationship model · break-glass policy · retention periods · de-identification method · device class · which
third parties receive PHI and under what agreements.
