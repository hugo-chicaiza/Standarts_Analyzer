# Domain profile: industrial control systems, IoT, critical infrastructure (OT)

## 1. Adversaries & motivation
Nation-states (disruption, pre-positioning) · ransomware crossing IT→OT · insiders/contractors with remote access ·
botnets recruiting devices · physical attackers with device access.

## 2. Crown jewels
Safety instrumented functions · control logic and setpoints · remote access paths · firmware and update channel ·
device identities/keys · historian and process data integrity · availability of the physical process.

## 3. Invariants that must hold
- Safety limits are enforced at the controller/device level, independent of software above it.
- Remote and engineering access is authenticated (MFA), brokered, time-bound, and logged.
- Firmware/config updates are signed and verified on device; rollback protection exists.
- IT and OT zones are segmented; conduits are explicit and minimal (IEC 62443 zones & conduits).
- Devices have unique credentials; no shared/default passwords; no hidden maintenance accounts.
- Loss of connectivity or malformed input leads to a safe state, not undefined behavior.

## 4. Priority abuse cases
Unauthenticated industrial protocols (Modbus/DNP3/OPC UA without security) exposed · default credentials · unsigned
OTA updates · debug ports/consoles enabled in production · cloud device APIs allowing device ID enumeration or command
injection · setpoint changes without range checks · time sync spoofing · memory-safety bugs in firmware parsers.

## 5. Severity calibration
- Critical: remote path to change control logic/setpoints or disable safety; fleet-wide firmware compromise;
  unauthenticated remote access.
- High: single-device takeover; process data integrity loss; denial of a control function.
- Medium: information disclosure about network topology/devices.

## 6. Standards to consider
IEC 62443 (3-3 system, 4-1 secure development, 4-2 components) · NIST SP 800-82 · NERC CIP (power) · ETSI EN 303 645
and EU Cyber Resilience Act (consumer/connected products) · UL 2900 · SEI CERT C, MISRA (firmware).

## 7. Questions for the owner
Security level target (SL 1–4) per zone · safety system independence · update mechanism · remote access model ·
device lifetime and patch policy · physical access assumptions.
