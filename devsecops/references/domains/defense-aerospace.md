# Domain profile: defense, aerospace, space, mission-critical government

> **Use limits.** This kit is decision support, not a qualified tool (DO-330), not IV&V, not RMF/ATO evidence.
> Before running it: confirm the program allows AI-assisted review, the data-handling level (CUI/ITAR/classified),
> and the model hosting authorization. As of Nov 2026 the US DoD has designated Anthropic a supply-chain risk and may
> bar contractors from using Claude on DoD work — check current status with your contracting/security office.
> Classified or ITAR code must never be sent to an unauthorized model endpoint.

## 1. Adversaries & motivation
Nation-state APTs (espionage, pre-positioning, sabotage) · supply-chain compromise of dependencies, toolchains and
build systems · insiders with clearances · hacktivists. Assume patient, well-resourced attackers with zero-days.

## 2. Crown jewels
Mission/command data and control paths · flight/vehicle/payload software · cryptographic keys and key management ·
classified/CUI/ITAR technical data · sensor/telemetry integrity · build and release pipeline · configuration baselines.

## 3. Invariants that must hold
- Safety-critical paths fail safe; no single fault or malformed input causes loss of mission/vehicle/life.
- Commands are authenticated, integrity-protected, replay-protected, and authorized per role/echelon.
- Separation of classification levels / security domains is enforced (no cross-domain flow without a guard).
- Every executable is traceable to reviewed source, built reproducibly, signed, with SBOM and provenance.
- Deterministic real-time behavior: bounded memory, no unbounded recursion/allocation on critical paths.
- All security-relevant events are audited to a tamper-evident store; time is from a trusted source.
- Cryptography is approved (FIPS 140-3 validated modules / CNSA 2.0 where required); no custom crypto.

## 4. Priority abuse cases
Command injection/spoofing/replay on control links · malformed telemetry/messages causing crashes or undefined
behavior (memory safety in C/C++/Ada) · dependency or toolchain tampering · debug/maintenance backdoors left enabled ·
hardcoded credentials in firmware · cross-domain data leakage · time/GPS spoofing effects · degraded-mode logic
bypassing authorization.

## 5. Severity calibration
- Critical: any path to unauthorized command/control, loss of safety function, cross-domain leak, key compromise,
  remote code execution, or build-pipeline compromise.
- High: denial of a mission function; integrity loss of telemetry/navigation data; memory-safety defect on an
  input-handling path; unauthenticated maintenance interface.
- Medium/low only when isolation and mission impact are verified, not assumed.

## 6. Standards to consider (program decides applicability)
NASA NPR 7150.2 + NASA-STD-8739.8 · DO-178C / DO-326A / DO-356A · DoD RMF (SP 800-37) & SP 800-53 Rev5 · DISA
Application Security & Development STIG · CMMC 2.0 / SP 800-171/172 · DoD Enterprise DevSecOps Reference Design ·
SEI CERT C/C++, MISRA C/C++, CWE Top 25 · FIPS 140-3, CNSA 2.0 · SLSA, SBOM (EO 14028).

## 7. Required complements (the kit cannot replace these)
Qualified static analyzers (e.g. for MISRA/CERT), formal methods where mandated, fuzzing of every external
interface, independent V&V, penetration testing, STIG checklists, configuration audits, human sign-off with
separation of duties. Record these in coverage as `not_checked` unless evidence of them is provided.

## 8. Questions for the owner
Data classification and hosting authorization · safety criticality level (DAL / NASA class) · applicable STIGs and
control baseline · approved crypto · interfaces and their trust levels · coding standard in force · IV&V provider.
