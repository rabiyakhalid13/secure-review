# Secure-Review — Final Report

**Course:** CS-353 Information Security
**Project:** Secure-Review — A Security-Hardened Client Review & Approval Portal
**Versions:** v1 (insecure baseline) · v2 (security-hardened)
**Stack:** Python + Flask · SQLite · HTML/CSS · bcrypt · cryptography (AES-256-GCM) · Flask-Limiter · Flask-WTF · Flask-Login

---

## 1. Project Overview

Secure-Review is a web portal where a **freelancer** shares reviewable draft files (image, video, PDF) with an **assigned client**, and the client records **Approve / Request-Changes** decisions. An **admin** oversees the system through an audit log.

The project delivers two versions from the same repository:

| Version | Branch | Purpose |
|---|---|---|
| **v1** | `main` | Working baseline with **deliberate vulnerabilities** — used to demonstrate attacks ("before") |
| **v2** | `v2-dev` | **Security-hardened** build — the same features secured ("after") |

The v1 weaknesses are intentionally preserved so the before/after demonstration shows real, exploitable flaws and how each is fixed in v2.

### Roles
- **Freelancer** — create projects, assign a client, upload files with version history.
- **Client** — view only assigned files, comment, approve or request changes.
- **Admin** — view the hash-chained audit log; cannot open client files.

---

## 2. Architecture

The application uses a **blueprint-based modular architecture**. In v2, the code is split into separate files — one per security concern — as specified in the project proposal, so each team member owns a clean, reviewable module.

```
secure-review (v2)
├── app.py          — entry point; app setup, CSRF, rate-limiter, session config
├── db.py           — SQLite schema + connection (parameterized queries)
├── auth.py         — registration, login, bcrypt, session timeout, lockout
├── projects.py     — project CRUD + client assignment
├── files.py        — upload, versioning, download (ownership check)
├── admin.py        — audit-log view + verification
├── crypto.py       — AES-256-GCM encryption, SHA-256, HMAC (innovations)
├── audit.py        — hash-chained + Merkle-anchored audit log (innovation)
├── attacks/
│   └── test_security.py — automated security regression tests
└── templates/      — Jinja2 HTML views (11 templates)
```

**Data flow:** Browser → Flask routes (blueprints) → `db.py` (parameterized SQLite) → filesystem (`uploads/`). Files are encrypted before storage; the audit log records every security-relevant action.

---

## 3. Security Features (v2)

Every v1 weakness has a corresponding v2 mitigation. The mapping follows the **CIA triad** and **OWASP Top 10 (2025)**.

### 3.1 Authentication — bcrypt password hashing (OWASP A07 / A04)
- **v1:** passwords stored in **plaintext / MD5**.
- **v2:** passwords hashed with **bcrypt** (`auth.py`). Login verifies via `bcrypt.checkpw`. No reversible password storage exists.

### 3.2 Authorization & Ownership — IDOR fix (OWASP A01 Broken Access Control)
- **v1:** any logged-in user could download any file by ID (Insecure Direct Object Reference / IDOR).
- **v2:** `files.py` enforces an **ownership check** (`owns_file_version`). A client can download only files assigned to them; unassigned clients receive **403**.

### 3.3 Cryptographic Encryption at Rest (OWASP A04 Cryptographic Failures)
- **v1:** uploaded files stored in **plaintext**.
- **v2:** files encrypted with **AES-256-GCM** (`crypto.py`) using a key loaded from `.env` (`ENCRYPTION_KEY`) — never hardcoded. A random 96-bit nonce is generated per encryption.

### 3.4 File Integrity — SHA-256 verification (OWASP A08 Software/Data Integrity)
- **v1:** no integrity check; files could be silently tampered.
- **v2:** each file version stores a **SHA-256** hash. On download, the hash is recomputed and verified, detecting any tampering.

### 3.5 Injection Prevention (OWASP A05 Injection)
- **v1:** SQL queries built with **f-strings** → SQL injection (`' OR 1=1--` logs in without a password).
- **v2:** all queries use **parameterized SQL** with placeholders (`?`) in `db.py` and across all blueprints. Injection payloads are rejected.

### 3.6 Input Validation & File Type Check (OWASP A02 / A05)
- **v2:** uploads validated by **extension**, **magic-byte** sniffing (real file type), and a **16 MB size limit**. Random stored filenames prevent guessing.

### 3.7 Session & Cookie Security (OWASP A07 Authentication Failures)
- **v1:** insecure cookies, no expiry.
- **v2:** `HttpOnly` + `SameSite=Lax` cookies, **30-minute session timeout**, secure session configuration.

### 3.8 Brute-Force Protection (OWASP A07)
- **v1:** no lockout, no rate-limiting.
- **v2:** **account lockout after 5 failed attempts** + **Flask-Limiter** rate-limiting on the login endpoint.

### 3.9 CSRF Protection (OWASP A05)
- **v1:** no CSRF tokens.
- **v2:** **Flask-WTF CSRF protection** enabled globally; all forms carry a `csrf_token` hidden input.

### 3.10 Audit Log — Hash-Chained + Merkle-Anchored (Innovation A — OWASP A09)
- **v1:** audit log was **editable/deletable** by admin.
- **v2:** audit entries form a **hash chain** — each entry's hash includes the previous entry's hash. Every **5 entries**, a **Merkle anchor** is recorded. The admin audit page has a **Verify** button that recomputes the chain and reports **OK** if intact, or flags tampering. Admin can **read** the audit log but **cannot edit or delete** entries.

### 3.11 Content-Bound Approval — HMAC (Innovation B — OWASP A08)
- **v2:** approval decisions are signed with an **HMAC** over the file content hash + approver + timestamp. A decision is only valid if the HMAC verifies against the actual file — so an approval cannot be forged or replayed against different content.

---

## 4. CIA Mapping Table

| # | Security Feature | CIA | OWASP 2025 |
|---|---|---|---|
| 1 | Roles + ownership check (IDOR fix) | Confidentiality | A01 Broken Access Control |
| 2 | AES-256-GCM encryption + bcrypt | Confidentiality | A04 Cryptographic Failures |
| 3 | SHA-256 per-version verification | Integrity | A08 Software/Data Integrity Failures |
| 4 | Hash-chained + Merkle audit log | Integrity | A09 Security Logging & Alerting Failures |
| 5 | Lockout + rate-limit + secure cookies | Availability | A07 Authentication Failures |
| 6 | Parameterized SQL + validation + CSRF | Integrity | A05 Injection |
| 7 | Random filenames + magic-byte check | Confidentiality / Integrity | A02 Security Misconfiguration |
| 8 | Same error message + admin audit-only access | Confidentiality | A06 Insecure Design |

---

## 5. Innovations

**Innovation A — Hash-Chained Audit Log with Merkle Anchors**
Every audit entry is cryptographically linked to the previous one (hash chain). Every 5 entries, a Merkle root anchor is recorded. Any tampering with a past entry breaks the chain, and the admin Verify button detects it. This makes the audit log **tamper-evident** without a trusted third party.

**Innovation B — Content-Bound HMAC Approval**
Approval decisions carry an HMAC signature over the file's content hash. The approval is only valid for that exact file content — preventing forged or replayed approvals. This binds a decision to the actual artifact it approves.

---

## 6. Testing Results

### 6.1 Security regression tests — `attacks/test_security.py`
Automated tests run against the live v2 server. **11/11 checks passed:**

1. ✅ Correct bcrypt login succeeds (302)
2. ✅ Wrong password rejected (200, no login)
3. ✅ SQL injection `' OR 1=1--` no longer logs in
4. ✅ Client blocked from /admin (403)
5. ✅ Freelancer uploads PNG (encrypted + SHA-256)
6. ✅ Stored file is encrypted (no plaintext PNG header)
7. ✅ Assigned client downloads file (200)
8. ✅ Downloaded bytes match original (integrity verified)
9. ✅ Unassigned client denied (403) — IDOR fixed
10. ✅ Client approval recorded (302) — Innovation B
11. ✅ Admin audit verification shows OK — Innovation A

### 6.2 Workflow smoke tests — 12/12 passed
Registration with email, forgot-password reset, login, project creation, upload, approve + comment, comment visible to freelancer, HMAC badge, project delete with physical file removal, admin audit with no edit/delete forms, verify button + chain OK.

---

## 7. Demonstration (Before / After)

The demo runs both versions locally on port 5000:

**Before (v1 / `main`):**
- SQL injection logs in without a password.
- IDOR: client2 downloads client1's file.
- Passwords stored in plaintext.
- Audit log editable/deletable.
- No lockout — unlimited brute-force attempts.

**After (v2 / `v2-dev`):**
- Same SQL injection attempt → rejected.
- Same IDOR attempt → 403 Forbidden.
- Passwords bcrypt-hashed.
- Audit log hash-chained; tampering detected by Verify.
- Lockout after 5 wrong attempts; rate-limit active.

---

## 8. Conclusion

Secure-Review v2 applies a complete security layer — covering the full CIA triad and mapping each mechanism to OWASP 2025 — while preserving all v1 workflow features. Two novel mechanisms (hash-chained Merkle-anchored audit log and content-bound HMAC approval) add tamper-evidence beyond standard hardening. All security and workflow tests pass, and the before/after demonstration clearly shows the impact of each fix.

**Test accounts:** `rabiya` / `talha` / `client1` / `client2` / `admin` — password `pass123`.
