# Secure-Review — Demo Script (Before / After)

**Purpose:** Demonstrate each v1 vulnerability, then show the same action blocked in v2.
**Setup:** Both versions run on port 5000. Run **one at a time** — stop v1 (Ctrl+C) before starting v2.

**Repo:** https://github.com/rabyakhalid13/secure-review
- v1 → `main` branch
- v2 → `v2-dev` branch

**Test accounts (both versions):** `rabiya` / `talha` / `client1` / `client2` / `admin` — password `pass123`

---

## Part A — BEFORE (v1 / `main`) — Attacks Work

**Start v1:**
```
pip install -r requirements.txt
python app.py
```
Open http://localhost:5000

### Attack 1 — SQL Injection
1. Open the login page.
2. Enter **username:** `' OR 1=1--`  **password:** anything
3. **Result (v1):** Logs in successfully → SQL injection works (queries built with f-strings).

### Attack 2 — IDOR (Insecure Direct Object Reference)
1. Log in as **client1**, open a project, download the file.
2. Note the download URL contains the file ID (e.g. `/files/1/download`).
3. Log out. Log in as **client2**.
4. Visit the **same** download URL (`/files/1/download`).
5. **Result (v1):** client2 downloads client1's file → IDOR vulnerability confirmed.

### Attack 3 — Plaintext Passwords
1. Open the SQLite DB (`secure_review.db`) or inspect user storage.
2. **Result (v1):** passwords stored in plaintext/MD5 → no hashing.

### Attack 4 — Editable Audit Log
1. Log in as **admin**, open the audit log.
2. **Result (v1):** audit entries can be edited/deleted → log is not tamper-evident.

### Attack 5 — No Brute-Force Protection
1. Attempt to log in with wrong passwords repeatedly.
2. **Result (v1):** unlimited attempts — no lockout, no rate-limit.

---

## Part B — AFTER (v2 / `v2-dev`) — Same Attacks Blocked

**Stop v1 (Ctrl+C). Start v2:**
```
pip install -r requirements.txt
# create .env with ENCRYPTION_KEY + SECRET_KEY
python app.py
```
Open http://localhost:5000

### Fix 1 — SQL Injection Blocked
1. Open login page. Enter **username:** `' OR 1=1--`  **password:** anything
2. **Result (v2):** Login **rejected** — parameterized SQL prevents injection.

### Fix 2 — IDOR Blocked
1. Log in as **client1**, download the assigned file → works (200).
2. Log in as **client2**, try the **same** download URL.
3. **Result (v2):** **403 Forbidden** — ownership check denies unassigned clients.

### Fix 3 — Passwords Hashed
1. Inspect user storage (DB).
2. **Result (v2):** passwords stored as **bcrypt** hashes — not reversible.

### Fix 4 — Tamper-Evident Audit Log
1. Log in as **admin**, open the audit log.
2. Click **Verify**.
3. **Result (v2):** chain + Merkle anchors verify → **OK**. Admin **cannot edit/delete** entries. Any tampering breaks the chain and is detected.

### Fix 5 — Brute-Force Blocked
1. Enter wrong password 5 times.
2. **Result (v2):** **account locked out**; Flask-Limiter rate-limits further attempts.

---

## Bonus — Innovations Demo (v2 only)

**Innovation A — Hash-Chained Audit Log:** Admin → Verify → chain shows **OK**. Explain that each entry links to the previous, with Merkle anchors every 5 entries.

**Innovation B — Content-Bound HMAC Approval:** Client approves a file → an HMAC badge appears. Explain the approval is signed over the file content, so it cannot be forged or replayed against different content.

---

## Automated Security Tests (v2)
Run from the v2 folder (server must be running):
```
python attacks/test_security.py
```
**Expected:** `11/11 checks passed`.

---

## Summary

| Attack | v1 (before) | v2 (after) |
|---|---|---|
| SQL Injection | ✅ Logs in | ❌ Blocked |
| IDOR | ✅ Downloads any file | ❌ 403 |
| Plaintext passwords | ✅ Stored plain | ❌ bcrypt hash |
| Editable audit log | ✅ Editable | ❌ Hash-chained, verifiable |
| Brute force | ✅ Unlimited | ❌ Lockout + rate-limit |

The demo shows a real insecure baseline being hardened into a secure application, with every fix mapped to the CIA triad and OWASP 2025.
