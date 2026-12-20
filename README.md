# Secure-Review — v1 (Insecure Baseline)

**Course:** CS-353 Information Security
**Version:** v1 — deliberately vulnerable baseline ("before")

## About

Secure-Review is a client review & approval portal where a freelancer uploads draft files for an assigned client, who then approves or requests changes. This is the **v1 version**, a working baseline with **deliberate security vulnerabilities** kept intact for the before/after demonstration.

The secured version is available on the `v2-dev` branch.

## Deliberate Vulnerabilities (intentionally kept)

This version is **not secure**. The following flaws are present on purpose so the "before" demo shows real, exploitable weaknesses:

1. **Plaintext passwords** — passwords stored in plaintext in the database, no hashing.
2. **SQL Injection** — SQL queries built with f-strings; `' OR 1=1--` logs in without a password.
3. **IDOR (Insecure Direct Object Reference)** — any logged-in user can download any file by changing the file ID in the URL.
4. **Unencrypted files** — uploaded files stored in plaintext on disk, no encryption, no hash.
5. **No lockout / rate-limit** — unlimited brute-force attempts allowed.
6. **Editable audit log** — admin can edit/delete audit entries; no tamper-evidence.
7. **No CSRF protection** — forms have no CSRF tokens.
8. **Insecure sessions** — no secure cookie settings, no session timeout.

## Roles

- **Freelancer** — create projects, assign a client, upload files with version history.
- **Client** — download assigned files, comment, approve or request changes.
- **Admin** — view users and the (editable) audit log.

## Run Locally

```powershell
pip install -r requirements.txt
python app.py