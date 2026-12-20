# Secure-Review — CIA & OWASP Top 10:2025 Mapping

**Owner:** Talha Zafar · **Course:** CS-353 Information Security
Every row is a weakness we show on **v1** (`main`, tag `v1-vulnerable`) and the defence that blocks it on **v2** (`v2-dev`).
OWASP edition used everywhere: **OWASP Top 10:2025**.

| # | Security feature (v2) | Attack shown on v1 (before) | Defence on v2 (after) | CIA goal | OWASP Top 10:2025 | Code |
|---|---|---|---|---|---|---|
| 1 | **bcrypt password hashing** | Open the database: passwords are readable plain text | Only slow, salted bcrypt hashes are stored; a stolen DB does not reveal passwords | Confidentiality | A04 Cryptographic Failures | `auth.py` |
| 2 | **Parameterized SQL** | Type `' OR 1=1--` as username → logged in without a password | Input is passed as data (`?` placeholders), never as SQL code → login fails | Integrity | A05 Injection | `db.py`, all blueprints |
| 3 | **Ownership & role checks (IDOR fix)** | Change the file ID in the URL → read another client's draft | Server checks the user is the project's freelancer or assigned client → 403; admin can read logs but not files; requests checked by owner | Confidentiality | A01 Broken Access Control | `files.py`, `projects.py`, `service_requests.py` |
| 4 | **AES-256-GCM encryption at rest** | Open `uploads/` → drafts readable as-is | Files stored encrypted (random 96-bit nonce per file); key only in `.env`; separate sub-keys per purpose (HKDF) | Confidentiality | A04 Cryptographic Failures | `crypto.py` |
| 5 | **SHA-256 integrity per file version** | Edit a stored file → client downloads the altered draft, nobody notices | SHA-256 recorded at upload, recomputed on every download → tamper warning (403) | Integrity | A08 Software or Data Integrity Failures | `crypto.py`, `files.py` |
| 6 | **Keyed hash-chained audit log** | Edit or delete an audit row → no trace | Each entry = HMAC(previous hash + entry); Merkle anchors every 5 entries; signed head checkpoint catches deleted newest rows; admin "Verify chain" shows the broken link | Integrity (accountability) | A09 Security Logging & Alerting Failures | `audit.py`, `admin.py` |
| 7 | **Content-bound approval signature (HMAC)** | Change an approval row / reuse an approval for another version | Approval signed over version id + file SHA-256 + status + client; altered approvals are not displayed as genuine | Integrity (non-repudiation) | A08 Software or Data Integrity Failures | `audit.py`, `projects.py` |
| 8 | **Login protection: lockout, rate limit, sessions, email verification** | Script guesses passwords / floods login; anyone registers with a fake email; reset any password by username | Lock after 5 failures, 10 logins/min per IP, HttpOnly + SameSite cookies, 30-min timeout, same error for wrong user/password, email link required before login, reset only via one-time emailed link | Availability + Confidentiality | A07 Authentication Failures | `auth.py`, `mailer.py`, `app.py` |

## Extra hardening (good viva answers)

| Control | CIA | OWASP 2025 |
|---|---|---|
| CSRF tokens on every form (Flask-WTF) | Integrity | A01 Broken Access Control |
| Upload allow-list + magic-byte check + 16 MB limit + random stored names (blocks `virus.exe` renamed `logo.ai`; `.svg`/`.html` refused) | Integrity | A05 Injection / A06 Insecure Design |
| Keys in `.env`, never in code; `debug=False` | Confidentiality | A02 Security Misconfiguration |
| Fail closed: decryption error or hash mismatch → refuse to serve; unknown file type → reject | Integrity / Availability | A10 Mishandling of Exceptional Conditions |
| Pinned dependency versions in `requirements.txt` | Integrity | A03 Software Supply Chain Failures |

## CIA coverage summary

- **Confidentiality:** rows 1, 3, 4, 8
- **Integrity:** rows 2, 5, 6, 7
- **Availability:** row 8 (lockout + rate limiting keep the service usable under brute force)

All three CIA goals and **7 of the 10** OWASP 2025 categories are covered as weakness → defence pairs (the course asks for at least 2).
