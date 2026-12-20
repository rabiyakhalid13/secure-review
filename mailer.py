"""
mailer.py  ·  Talha
Email sending + one-time email tokens for Secure-Review (v2).

Why this exists (OWASP 2025 A07 Authentication Failures):
  v1/v2 accepted ANY email at registration, so anyone could sign up as
  "boss@company.com" without owning that inbox. Now:
    - a new account must click a link sent to its email before it can log in
    - "Forgot password" sends a reset link to the VERIFIED email only

How the tokens are kept safe:
  - token = secrets.token_urlsafe(32)  -> 256 bits of randomness, unguessable
  - the DATABASE stores only SHA-256(token), never the token itself, so a
    stolen database cannot be used to verify accounts or reset passwords
  - every token has a purpose ("verify" / "reset"), an expiry time, and can be
    used ONCE (used = 1 afterwards)

Sending mail:
  - If SMTP_HOST is set in .env, real email is sent over SMTP with STARTTLS
    (e.g. Gmail: smtp.gmail.com, port 587, an "App password" — never your real
    Gmail password).
  - If SMTP_HOST is NOT set (classroom demo), the email is printed in the
    terminal running `python app.py`. It is never shown in the browser,
    otherwise a fake email address could still verify itself.
"""
import os
import smtplib
import secrets
from datetime import datetime, timedelta
from email.message import EmailMessage

from dotenv import load_dotenv

from db import get_db
from crypto import sha256_bytes

load_dotenv()

TIME_FMT = "%Y-%m-%d %H:%M:%S"
TOKEN_LIFETIME = {
    "verify": timedelta(hours=24),
    "reset": timedelta(minutes=30),   # password resets expire quickly
}

# Tests read the last messages from here (only filled in console/demo mode).
SENT_MAIL = []


# ------------------------------------------------------------------ tokens
def _hash_token(token: str) -> str:
    return sha256_bytes(token.encode("utf-8"))


def create_token(user_id: int, purpose: str) -> str:
    """Create a one-time token, store only its hash, return the raw token."""
    if purpose not in TOKEN_LIFETIME:
        raise ValueError("unknown token purpose")
    token = secrets.token_urlsafe(32)
    expires = (datetime.now() + TOKEN_LIFETIME[purpose]).strftime(TIME_FMT)
    conn = get_db()
    # Only the newest link works: older unused tokens for the same purpose die.
    conn.execute("UPDATE email_tokens SET used = 1 WHERE user_id = ? AND purpose = ? AND used = 0",
                 (user_id, purpose))
    conn.execute(
        "INSERT INTO email_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, ?, ?, ?)",
        (user_id, purpose, _hash_token(token), expires),
    )
    conn.commit()
    conn.close()
    return token


def check_token(token: str, purpose: str):
    """Return the token row if it is valid (right purpose, unused, not expired), else None."""
    if not token or len(token) > 200:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM email_tokens WHERE token_hash = ? AND purpose = ? AND used = 0",
        (_hash_token(token), purpose),
    ).fetchone()
    conn.close()
    if row is None:
        return None
    if datetime.strptime(row["expires_at"], TIME_FMT) < datetime.now():
        return None
    return row


def consume_token(token_id: int) -> None:
    """Mark a token as used so the same link cannot be replayed."""
    conn = get_db()
    conn.execute("UPDATE email_tokens SET used = 1 WHERE id = ?", (token_id,))
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ sending
def send_email(to_addr: str, subject: str, body: str) -> None:
    host = os.getenv("SMTP_HOST", "").strip()
    if not host:
        # Demo mode: show the email in the server terminal only.
        SENT_MAIL.append({"to": to_addr, "subject": subject, "body": body})
        print("\n" + "=" * 60)
        print(f"[DEMO EMAIL — set SMTP_HOST in .env to send real mail]")
        print(f"To: {to_addr}\nSubject: {subject}\n\n{body}")
        print("=" * 60 + "\n", flush=True)
        return

    msg = EmailMessage()
    msg["From"] = os.getenv("MAIL_FROM") or os.getenv("SMTP_USER", "")
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg.set_content(body)
    port = int(os.getenv("SMTP_PORT", "587"))
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        smtp.starttls()                               # encrypt the connection
        user = os.getenv("SMTP_USER")
        if user:
            smtp.login(user, os.getenv("SMTP_PASSWORD", ""))
        smtp.send_message(msg)


def send_verification(to_addr: str, username: str, link: str) -> None:
    send_email(
        to_addr, "Secure-Review: verify your email",
        f"Hi {username},\n\nConfirm this email address to activate your Secure-Review "
        f"account:\n\n{link}\n\nThe link works once and expires in 24 hours. "
        f"If you did not sign up, ignore this email.",
    )


def send_password_reset(to_addr: str, username: str, link: str) -> None:
    send_email(
        to_addr, "Secure-Review: reset your password",
        f"Hi {username},\n\nSomeone asked to reset your Secure-Review password. "
        f"If it was you, open:\n\n{link}\n\nThe link works once and expires in 30 minutes. "
        f"If it was not you, ignore this email — your password stays the same.",
    )
