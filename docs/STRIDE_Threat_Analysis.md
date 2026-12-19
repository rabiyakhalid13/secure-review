# STRIDE threat analysis — Secure-Review v2
**Prepared by:** Wajid Ali Khan | **Scope:** authentication, access control, and related v2 integration

## System and trust boundaries

Freelancers create projects, assign clients and upload draft versions.
Assigned clients can download and review their project's drafts. Admins
manage users and inspect audit information, but are not project reviewers.

```mermaid
flowchart LR
  F[Freelancer browser] -->|Session + CSRF| A[Flask routes]
  C[Client browser] -->|Session + CSRF| A
  M[Admin browser] -->|Session + CSRF| A
  A -->|Role and project authorization| D[(SQLite: users, projects, approvals, audit)]
  A -->|AES-GCM encrypted application files| S[(Upload storage)]
  K[Environment secrets] --> A
```

Trust boundaries: browser-to-server requests, role/ownership checks before
access to another user's records, the database/file system, and secret
configuration. Assets: credentials, sessions, draft contents, version
digests, approval status and audit history. The vulnerable v1 branch remains
separate for coursework comparison; v2 combines the team's earlier controls
with the fixes proposed here.

## Threats and controls

| ID / STRIDE | Threat and impact | Risk before control | v2 mitigation and validation |
|---|---|---|---|
| S1 — Spoofing | Password guessing or unsafe recovery lets someone impersonate a user. | High | bcrypt verification; generic login errors; five-attempt lockout for five minutes; ten login POSTs/minute/IP; reset expired lockout; unverified password recovery disabled. Tests: login, lockout, rate limit, recovery. |
| S2 — Spoofing | Stolen or forcibly changed session enables user impersonation or logout. | High | Signed Flask session with required secret, HttpOnly/SameSite=Lax, absolute 30-minute login age, clear session on login/logout; CSRF on POST; POST-only logout. Secure cookie flag required on HTTPS. Tests: cookie flags, session expiry, CSRF. |
| T1 — Tampering | Altered stored file or approval changes what was reviewed. | High | Existing AES-GCM and SHA-256 check protect downloads; existing HMAC binds approval to version ID, digest, status and client. This change verifies signatures and assigned client before display. Tests: ciphertext corruption, signature alteration and cross-version signature rejection. |
| T2 — Tampering | Injected SQL or markup changes data or executes in another user's browser. | High | Parameterized database queries and Jinja escaping; strict role/status validation and CSRF-protected mutations. Tests: login injection input, invalid roles/status, escaped review comment. |
| R1 — Repudiation | A user denies an action or audit records are modified. | High | Existing SHA-256 audit chain and Merkle anchors; read-only admin audit interface, authenticated verification, failed-login audit records. Tests: anchor validation and mutated row detection. |
| I1 — Information disclosure | A user accesses another project's private metadata or draft bytes. | High | Project list/detail and download scoped to assigned owner/client; admin not exempt. Encrypted upload storage; no original filenames on disk, password hashes not displayed by admin. Tests: unrelated users/admin denied, valid download returns exact bytes. |
| D1 — Denial of service | Excessive authentication requests or uploads consume resources. | Medium–high | Login rate limit and lockout; file extension, magic-byte and 16 MiB file checks; 17 MiB request cap; encryption before writing app-managed blobs. Tests: rate limit, invalid type, oversized request. |
| E1 — Elevation of privilege | Public user registers as admin or accesses privileged mutations; freelancer uploads into someone else's project. | High | Public role allowlist (client/freelancer), validate assigned client role, require actual owner for uploads/file creation/deletion and actual assigned client for approvals; protected admin routes, POST/CSRF user deletion, administrator deletion prohibited. Tests: privilege rejection, project ownership, review scope, admin restrictions. |

## Validation and residual risks

Run `python -m unittest discover -s tests -v` from the v2 root.
The regression suite covers all six STRIDE categories with isolated, disposable
test data and genuine Flask CSRF tokens. It includes positive (authorized
workflow) and negative (denied or tampered) cases, not just HTTP success checks.

Remaining work for deployment: use HTTPS with Secure cookies, separate strong
random session and encryption keys, non-demo credentials, external shared
rate-limit storage and resource quotas; implement identity-verified password
recovery, timing-resistant account-enumeration mitigation and stronger session
revocation/MFA as appropriate. A user can still trigger lockouts for another
account. Magic-byte checks are not malware scanning; request parsing may use
temporary storage. The existing HMAC and encryption key sharing needs key
separation/rotation. Audit anchors live in the same database, so a privileged
database attacker who can rewrite both records and anchors is not prevented;
external anchoring, completeness checks and concurrent-write hardening are
follow-up work. Data migration and multi-worker/load/hardening tests are outside
this local coursework regression test scope. No claim of production readiness
or complete attack prevention is made.
