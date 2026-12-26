# OWASP ASVS 5.0.0 — Requirement Library Index

Source: OWASP Application Security Verification Standard 5.0.0 (May 2025). License: Creative Commons Attribution-ShareAlike 4.0. Requirement text is taken from the source document; only line wrapping and typographic characters were normalized.

## How levels work (from the ASVS text)

- Each requirement carries the **lowest level at which it applies**: `[L1]`, `[L2]` or `[L3]`.
- Levels are cumulative. Target L1 = all `[L1]`. Target L2 = all `[L1]` + `[L2]`. Target L3 = all `[L1]` + `[L2]` + `[L3]`.
- ASVS describes L1 as the minimum starting point (first-layer defenses), L2 as the level most applications should strive for, and L3 as the level for the highest assurance (defense-in-depth and hard-to-implement controls).
- ASVS leaves the choice of level to the organization based on risk; the level is not decided by this library.

## Line format used in every chapter file

`- **<requirement id>** [L<min level>] <requirement text>`

Each chapter file contains: chapter objective, then per section: scope text, the requirement list, and section notes (if the standard has any).

## Chapters (17 chapters, 345 requirements: L1 70, L2 183, L3 92)

| Chapter | File | L1 | L2 | L3 | Total |
|---|---|---|---|---|---|
| V1 Encoding and Sanitization | `v01-encoding-and-sanitization.md` | 8 | 19 | 3 | 30 |
| V2 Validation and Business Logic | `v02-validation-and-business-logic.md` | 4 | 7 | 2 | 13 |
| V3 Web Frontend Security | `v03-web-frontend-security.md` | 8 | 11 | 12 | 31 |
| V4 API and Web Service | `v04-api-and-web-service.md` | 2 | 8 | 6 | 16 |
| V5 File Handling | `v05-file-handling.md` | 4 | 5 | 4 | 13 |
| V6 Authentication | `v06-authentication.md` | 13 | 22 | 12 | 47 |
| V7 Session Management | `v07-session-management.md` | 6 | 12 | 1 | 19 |
| V8 Authorization | `v08-authorization.md` | 4 | 3 | 6 | 13 |
| V9 Self-contained Tokens | `v09-self-contained-tokens.md` | 4 | 3 | 0 | 7 |
| V10 OAuth and OIDC | `v10-oauth-and-oidc.md` | 5 | 24 | 7 | 36 |
| V11 Cryptography | `v11-cryptography.md` | 3 | 11 | 10 | 24 |
| V12 Secure Communication | `v12-secure-communication.md` | 3 | 6 | 3 | 12 |
| V13 Configuration | `v13-configuration.md` | 1 | 12 | 8 | 21 |
| V14 Data Protection | `v14-data-protection.md` | 2 | 7 | 4 | 13 |
| V15 Secure Coding and Architecture | `v15-secure-coding-and-architecture.md` | 3 | 10 | 8 | 21 |
| V16 Security Logging and Error Handling | `v16-security-logging-and-error-handling.md` | 0 | 16 | 1 | 17 |
| V17 WebRTC | `v17-webrtc.md` | 0 | 7 | 5 | 12 |

## Section map

Per section: id, title, requirement counts, and the first sentence of the section scope text.

### V1 Encoding and Sanitization — `v01-encoding-and-sanitization.md`

Chapter objective (first sentence): This chapter addresses the most common web application security weaknesses related to the unsafe processing of untrusted data.

- **V1.1 Encoding and Sanitization Architecture** (L1: 0, L2: 2, L3: 0) — In the sections below, syntax-specific or interpreter-specific requirements for safely processing unsafe content to avoid security vulnerabilities are provided.
- **V1.2 Injection Prevention** (L1: 5, L2: 4, L3: 1) — Output encoding or escaping, performed close to or adjacent to a potentially dangerous context, is critical to the security of any application.
- **V1.3 Sanitization** (L1: 2, L2: 9, L3: 1) — The ideal protection against using untrusted content in an unsafe context is to use context-specific encoding or escaping, which maintains the same semantic meaning of the unsafe content but renders it safe for use in that particular context, as discussed in more detail in the previous section.
- **V1.4 Memory, String, and Unmanaged Code** (L1: 0, L2: 3, L3: 0) — The following requirements address risks associated with unsafe memory use, which generally apply when the application uses a systems language or unmanaged code.
- **V1.5 Safe Deserialization** (L1: 1, L2: 1, L3: 1) — The conversion of data from a stored or transmitted representation into actual application objects (deserialization) has historically been the cause of various code injection vulnerabilities.

### V2 Validation and Business Logic — `v02-validation-and-business-logic.md`

Chapter objective (first sentence): This chapter aims to ensure that a verified application meets the following high-level goals:

- **V2.1 Validation and Business Logic Documentation** (L1: 1, L2: 2, L3: 0) — Validation and business logic documentation should clearly define business logic limits, validation rules, and contextual consistency of combined data items, so it is clear what needs to be implemented in the application.
- **V2.2 Input Validation** (L1: 2, L2: 1, L3: 0) — Effective input validation controls enforce business or functional expectations around the type of data the application expects to receive.
- **V2.3 Business Logic Security** (L1: 1, L2: 3, L3: 1) — This section considers key requirements to ensure that the application enforces business logic processes in the correct way and is not vulnerable to attacks that exploit the logic and flow of the application.
- **V2.4 Anti-automation** (L1: 0, L2: 1, L3: 1) — This section includes anti-automation controls to ensure that human-like interactions are required and excessive automated requests are prevented.

### V3 Web Frontend Security — `v03-web-frontend-security.md`

Chapter objective (first sentence): This category focuses on requirements designed to protect against attacks executed via a web frontend.

- **V3.1 Web Frontend Security Documentation** (L1: 0, L2: 0, L3: 1) — This section outlines the browser security features that should be specified in the application's documentation.
- **V3.2 Unintended Content Interpretation** (L1: 2, L2: 0, L3: 1) — Rendering content or functionality in an incorrect context can result in malicious content being executed or displayed.
- **V3.3 Cookie Setup** (L1: 1, L2: 3, L3: 1) — This section outlines requirements for securely configuring sensitive cookies to provide a higher level of assurance that they were created by the application itself and to prevent their contents from leaking or being inappropriately modified.
- **V3.4 Browser Security Mechanism Headers** (L1: 2, L2: 4, L3: 2) — This section describes which security headers should be set on HTTP responses to enable browser security features and restrictions when handling responses from the application.
- **V3.5 Browser Origin Separation** (L1: 3, L2: 2, L3: 3) — When accepting a request to sensitive functionality on the server side, the application needs to ensure the request is initiated by the application itself or by a trusted party and has not been forged by an attacker.
- **V3.6 External Resource Integrity** (L1: 0, L2: 0, L3: 1) — This section provides guidance for the safe hosting of content on third-party sites.
- **V3.7 Other Browser Security Considerations** (L1: 0, L2: 2, L3: 3) — This section includes various other security controls and modern browser security features required for client-side browser security.

### V4 API and Web Service — `v04-api-and-web-service.md`

Chapter objective (first sentence): Several considerations apply specifically to applications that expose APIs for use by web browsers or other consumers (commonly using JSON, XML, or GraphQL).

- **V4.1 Generic Web Service Security** (L1: 1, L2: 2, L3: 2) — This section addresses general web service security considerations and, consequently, basic web service hygiene practices.
- **V4.2 HTTP Message Structure Validation** (L1: 0, L2: 1, L3: 4) — This section explains how the structure and header fields of an HTTP message should be validated to prevent attacks such as request smuggling, response splitting, header injection, and denial of service via overly long HTTP messages.
- **V4.3 GraphQL** (L1: 0, L2: 2, L3: 0) — GraphQL is becoming more common as a way of creating data-rich clients that are not tightly coupled to a variety of backend services.
- **V4.4 WebSocket** (L1: 1, L2: 3, L3: 0) — WebSocket is a communications protocol that provides a simultaneous two-way communication channel over a single TCP connection.

### V5 File Handling — `v05-file-handling.md`

Chapter objective (first sentence): The use of files can present a variety of risks to the application, including denial of service, unauthorized access, and storage exhaustion.

- **V5.1 File Handling Documentation** (L1: 0, L2: 1, L3: 0) — This section includes a requirement to document the expected characteristics of files accepted by the application, as a necessary precondition for developing and verifying relevant security checks.
- **V5.2 File Upload and Content** (L1: 2, L2: 1, L3: 3) — File upload functionality is a primary source of untrusted files.
- **V5.3 File Storage** (L1: 2, L2: 0, L3: 1) — This section includes requirements to prevent files from being inappropriately executed after upload, to detect dangerous content, and to avoid untrusted data being used to control where files are being stored.
- **V5.4 File Download** (L1: 0, L2: 3, L3: 0) — This section contains requirements to mitigate risks when serving files to be downloaded, including path traversal and injection attacks.

### V6 Authentication — `v06-authentication.md`

Chapter objective (first sentence): Authentication is the process of establishing or confirming the authenticity of an individual or device.

- **V6.1 Authentication Documentation** (L1: 1, L2: 2, L3: 0) — This section contains requirements detailing the authentication documentation that should be maintained for an application.
- **V6.2 Password Security** (L1: 8, L2: 4, L3: 0) — Passwords, called "Memorized Secrets" by NIST SP 800-63, include passwords, passphrases, PINs, unlock patterns, and picking the correct kitten or another image element.
- **V6.3 General Authentication Security** (L1: 2, L2: 2, L3: 4) — This section contains general requirements for the security of authentication mechanisms as well as setting out the different expectations for levels.
- **V6.4 Authentication Factor Lifecycle and Recovery** (L1: 2, L2: 2, L3: 2) — Authentication factors may include passwords, soft tokens, hardware tokens, and biometric devices.
- **V6.5 General Multi-factor authentication requirements** (L1: 0, L2: 5, L3: 3) — This section provides general guidance that will be relevant to various different multi-factor authentication methods.
- **V6.6 Out-of-Band authentication mechanisms** (L1: 0, L2: 3, L3: 1) — This usually involves the authentication server communicating with a physical device over a secure secondary channel.
- **V6.7 Cryptographic authentication mechanism** (L1: 0, L2: 0, L3: 2) — Cryptographic authentication mechanisms include smart cards or FIDO keys, where the user has to plug in or pair the cryptographic device to the computer to complete authentication.
- **V6.8 Authentication with an Identity Provider** (L1: 0, L2: 4, L3: 0) — Identity Providers (IdPs) provide federated identity for users.

### V7 Session Management — `v07-session-management.md`

Chapter objective (first sentence): Session management mechanisms allow applications to correlate user and device interactions over time, even when using stateless communication protocols (such as HTTP).

- **V7.1 Session Management Documentation** (L1: 0, L2: 3, L3: 0) — There is no single pattern that suits all applications.
- **V7.2 Fundamental Session Management Security** (L1: 4, L2: 0, L3: 0) — This section satisfies the essential requirements of secure sessions by verifying that session tokens are securely generated and validated.
- **V7.3 Session Timeout** (L1: 0, L2: 2, L3: 0) — Session timeout mechanisms serve to minimize the window of opportunity for session hijacking and other forms of session abuse.
- **V7.4 Session Termination** (L1: 2, L2: 3, L3: 0) — Session termination may be handled either by the application itself or by the SSO provider if the SSO provider is handling session management instead of the application.
- **V7.5 Defenses Against Session Abuse** (L1: 0, L2: 2, L3: 1) — This section provides requirements to mitigate the risk posed by active sessions that are either hijacked or abused through vectors that rely on the existence and capabilities of active user sessions.
- **V7.6 Federated Re-authentication** (L1: 0, L2: 2, L3: 0) — This section relates to those writing Relying Party (RP) or Identity Provider (IdP) code.

### V8 Authorization — `v08-authorization.md`

Chapter objective (first sentence): Authorization ensures that access is granted only to permitted consumers (users, servers, and other clients).

- **V8.1 Authorization Documentation** (L1: 1, L2: 1, L3: 2) — Comprehensive authorization documentation is essential to ensure that security decisions are consistently applied, auditable, and aligned with organizational policies.
- **V8.2 General Authorization Design** (L1: 2, L2: 1, L3: 1) — Implementing granular authorization controls at the function, data, and field levels ensures that consumers can access only what has been explicitly granted to them.
- **V8.3 Operation Level Authorization** (L1: 1, L2: 0, L3: 2) — The immediate application of authorization changes in the appropriate tier of an application's architecture is crucial to preventing unauthorized actions, especially in dynamic environments.
- **V8.4 Other Authorization Considerations** (L1: 0, L2: 1, L3: 1) — Additional considerations for authorization, particularly for administrative interfaces and multi-tenant environments, help prevent unauthorized access.

### V9 Self-contained Tokens — `v09-self-contained-tokens.md`

Chapter objective (first sentence): The concept of a self-contained token is mentioned in the original RFC 6749 OAuth 2.0 from 2012.

- **V9.1 Token source and integrity** (L1: 3, L2: 0, L3: 0) — This section includes requirements to ensure that the token has been produced by a trusted party and has not been tampered with.
- **V9.2 Token content** (L1: 1, L2: 3, L3: 0) — Before making security decisions based on the content of a self-contained token, it is necessary to validate that the token has been presented within its validity period and that it is intended for use by the receiving service and for the purpose for which it was presented.

### V10 OAuth and OIDC — `v10-oauth-and-oidc.md`

Chapter objective (first sentence): OAuth2 (referred to as OAuth in this chapter) is an industry-standard framework for delegated authorization.

- **V10.1 Generic OAuth and OIDC Security** (L1: 0, L2: 2, L3: 0) — This section covers generic architectural requirements that apply to all applications using OAuth or OIDC.
- **V10.2 OAuth Client** (L1: 0, L2: 2, L3: 1) — These requirements detail the responsibilities for OAuth client applications.
- **V10.3 OAuth Resource Server** (L1: 0, L2: 4, L3: 1) — In the context of ASVS and this chapter, the resource server is an API.
- **V10.4 OAuth Authorization Server** (L1: 5, L2: 6, L3: 5) — These requirements detail the responsibilities for OAuth authorization servers, including OpenID Providers.
- **V10.5 OIDC Client** (L1: 0, L2: 5, L3: 0) — As the OIDC relying party acts as an OAuth client, the requirements from the section "OAuth Client" apply as well.
- **V10.6 OpenID Provider** (L1: 0, L2: 2, L3: 0) — As OpenID Providers act as OAuth authorization servers, the requirements from the section "OAuth Authorization Server" apply as well.
- **V10.7 Consent Management** (L1: 0, L2: 3, L3: 0) — These requirements cover the verification of the user's consent by the authorization server.

### V11 Cryptography — `v11-cryptography.md`

Chapter objective (first sentence): The objective of this chapter is to define best practices for the general use of cryptography, as well as to instill a fundamental understanding of cryptographic principles and inspire a shift toward more resilient and modern approaches.

- **V11.1 Cryptographic Inventory and Documentation** (L1: 0, L2: 2, L3: 2) — Applications need to be designed with strong cryptographic architecture to protect data assets according to their classification.
- **V11.2 Secure Cryptography Implementation** (L1: 0, L2: 3, L3: 2) — This section defines the requirements for the selection, implementation, and ongoing management of core cryptographic algorithms for an application.
- **V11.3 Encryption Algorithms** (L1: 2, L2: 1, L3: 2) — Authenticated encryption algorithms built on AES and CHACHA20 form the backbone of modern cryptographic practice.
- **V11.4 Hashing and Hash-based Functions** (L1: 1, L2: 3, L3: 0) — Cryptographic hashes are used in a wide variety of cryptographic protocols, such as digital signatures, HMAC, key derivation functions (KDF), random bit generation, and password storage.
- **V11.5 Random Values** (L1: 0, L2: 1, L3: 1) — Cryptographically secure Pseudo-random Number Generation (CSPRNG) is incredibly difficult to get right.
- **V11.6 Public Key Cryptography** (L1: 0, L2: 1, L3: 1) — Public Key Cryptography will be used where it is not possible or not desirable to share a secret key between multiple parties.
- **V11.7 In-Use Data Cryptography** (L1: 0, L2: 0, L3: 2) — Protecting data while it is being processed is paramount.

### V12 Secure Communication — `v12-secure-communication.md`

Chapter objective (first sentence): This chapter includes requirements related to the specific mechanisms that should be in place to protect data in transit, both between an end-user client and a backend service, as well as between internal and backend services.

- **V12.1 General TLS Security Guidance** (L1: 1, L2: 2, L3: 2) — This section provides initial guidance on how to secure TLS communications.
- **V12.2 HTTPS Communication with External Facing Services** (L1: 2, L2: 0, L3: 0) — Ensure all HTTP traffic to external-facing services which the application exposes is sent encrypted, with publicly trusted certificates.
- **V12.3 General Service to Service Communication Security** (L1: 0, L2: 4, L3: 1) — Server communications (both internal and external) involve more than just HTTP.

### V13 Configuration — `v13-configuration.md`

Chapter objective (first sentence): The application's default configuration must be secure for use on the Internet.

- **V13.1 Configuration Documentation** (L1: 0, L2: 1, L3: 3) — This section outlines documentation requirements for how the application communicates with internal and external services, as well as techniques to prevent loss of availability due to service inaccessibility.
- **V13.2 Backend Communication Configuration** (L1: 0, L2: 5, L3: 1) — Applications interact with multiple services, including APIs, databases, or other components.
- **V13.3 Secret Management** (L1: 0, L2: 2, L3: 2) — Secret management is an essential configuration task to ensure the protection of data used in the application.
- **V13.4 Unintended Information Leakage** (L1: 1, L2: 4, L3: 2) — Production configurations should be hardened to avoid disclosing unnecessary data.

### V14 Data Protection — `v14-data-protection.md`

Chapter objective (first sentence): Applications cannot account for all usage patterns and user behaviors, and should therefore implement controls to limit unauthorized access to sensitive data on client devices.

- **V14.1 Data Protection Documentation** (L1: 0, L2: 2, L3: 0) — A key prerequisite for being able to protect data is to categorize what data should be considered sensitive.
- **V14.2 General Data Protection** (L1: 1, L2: 3, L3: 4) — This section contains various practical requirements related to the protection of data.
- **V14.3 Client-side Data Protection** (L1: 1, L2: 2, L3: 0) — This section contains requirements preventing data from leaking in specific ways at the client or user agent side of an application.

### V15 Secure Coding and Architecture — `v15-secure-coding-and-architecture.md`

Chapter objective (first sentence): Many ASVS requirements either relate to a particular area of security, such as authentication or authorization, or pertain to a particular type of application functionality, such as logging or file handling.

- **V15.1 Secure Coding and Architecture Documentation** (L1: 1, L2: 2, L3: 2) — Many requirements for establishing a secure and defensible architecture depend on clear documentation of decisions made regarding the implementation of specific security controls and the components used within the application.
- **V15.2 Security Architecture and Dependencies** (L1: 1, L2: 2, L3: 2) — This section includes requirements for handling risky, outdated, or insecure dependencies and components through dependency management.
- **V15.3 Defensive Coding** (L1: 1, L2: 6, L3: 0) — This section covers vulnerability types, including type juggling, prototype pollution, and others, which result from using insecure coding patterns in a particular language.
- **V15.4 Safe Concurrency** (L1: 0, L2: 0, L3: 4) — Concurrency issues such as race conditions, time-of-check to time-of-use (TOCTOU) vulnerabilities, deadlocks, livelocks, thread starvation, and improper synchronization can lead to unpredictable behavior and security risks.

### V16 Security Logging and Error Handling — `v16-security-logging-and-error-handling.md`

Chapter objective (first sentence): Security logs are distinct from error or performance logs and are used to record security-relevant events such as authentication decisions, access control decisions, and attempts to bypass security controls, such as input validation or business logic validation.

- **V16.1 Security Logging Documentation** (L1: 0, L2: 1, L3: 0) — This section ensures a clear and complete inventory of logging across the application stack.
- **V16.2 General Logging** (L1: 0, L2: 5, L3: 0) — This section provides requirements to ensure that security logs are consistently structured and contain the expected metadata.
- **V16.3 Security Events** (L1: 0, L2: 4, L3: 0) — This section defines requirements for logging security-relevant events within the application.
- **V16.4 Log Protection** (L1: 0, L2: 3, L3: 0) — Logs are valuable forensic artifacts and must be protected.
- **V16.5 Error Handling** (L1: 0, L2: 3, L3: 1) — This section defines requirements to ensure that applications fail gracefully and securely without disclosing sensitive internal details.

### V17 WebRTC — `v17-webrtc.md`

Chapter objective (first sentence): Web Real-Time Communication (WebRTC) enables real-time voice, video, and data exchange in modern applications.

- **V17.1 TURN Server** (L1: 0, L2: 1, L3: 1) — This section defines security requirements for systems that operate their own TURN (Traversal Using Relays around NAT) servers.
- **V17.2 Media** (L1: 0, L2: 4, L3: 4) — These requirements only apply to systems that host their own WebRTC media servers, such as Selective Forwarding Units (SFUs), Multipoint Control Units (MCUs), recording servers, or gateway servers.
- **V17.3 Signaling** (L1: 0, L2: 2, L3: 0) — This section defines requirements for systems that operate their own WebRTC signaling servers.
