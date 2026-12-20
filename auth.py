"""
auth.py  ·  Wajid
Authentication & access control for Secure-Review (v2).

Owns (OWASP 2025 A07 Authentication Failures / A01 Broken Access Control):
  - bcrypt password hashing (no plaintext, no MD5)
  - secure session cookies (HttpOnly, SameSite=Lax, 30-min timeout)
  - account lockout after 5 failed attempts + rate limiting (Flask-Limiter)
  - identical error message for unknown user vs. wrong password
  - RBAC: current_user() + require_role() decorator
  - registration / login / logout / forgot-password routes (as a Blueprint)

Email ownership (added by Talha, see mailer.py):
  - new accounts must click an emailed link before they can log in
  - forgot-password sends a one-time, 30-minute reset link to the verified email
  - responses never reveal whether an email/username exists (no enumeration)
"""
import re
import sqlite3
import functools
from datetime import datetime, timedelta

import bcrypt
from flask import (
    Blueprint, render_template, request, redirect, url_for, session, flash,
)
from flask_limiter import Limiter

from db import get_db
from audit import append_audit
import mailer

auth_bp = Blueprint("auth", __name__)

# One Limiter instance shared across the app (configured in app.py).
limiter = Limiter(key_func=lambda: request.remote_addr, default_limits=["100 per minute"])

# Lockout policy
LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 5
SESSION_TIMEOUT_MINUTES = 30

# Simple, strict email shape check (real ownership is proven by the email link).
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


# ------------------------------------------------------------------ helpers
def hash_password(password: str) -> str:
    """bcrypt hash. Returns a utf-8 string for DB storage."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """bcrypt verify. Returns False on any mismatch (never raises)."""
    if not hashed:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def current_user():
    """Return the logged-in user row, or None.

    V2: parameterized SQL (no f-string) — closes the SQL-injection hole from v1.
    Also enforces a 30-minute session timeout.
    """
    uid = session.get("user_id")
    if uid is None:
        return None

    last = session.get("login_time")
    if not last:
        session.clear()
        return None
    if last:
        try:
            logged_in = datetime.strptime(last, "%Y-%m-%d %H:%M:%S")
            if datetime.now() - logged_in > timedelta(minutes=SESSION_TIMEOUT_MINUTES):
                session.clear()
                return None
        except ValueError:
            session.clear()
            return None

    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    if row is None:
        session.clear()
    return row


def password_ok(password: str) -> bool:
    """Same password rules everywhere: 10+ characters, max 72 bytes (bcrypt limit)."""
    return len(password) >= 10 and len(password.encode("utf-8")) <= 72


def _send_verification_link(user_id: int, email: str, username: str) -> None:
    token = mailer.create_token(user_id, "verify")
    link = url_for("auth.verify_email", token=token, _external=True)
    mailer.send_verification(email, username, link)


def require_role(*roles):
    """Decorator: redirect to login if not authenticated, 403 if wrong role."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            u = current_user()
            if not u:
                return redirect(url_for("auth.login"))
            if u["role"] not in roles:
                return render_template("error.html", user=u, code=403,
                                       message="You do not have access to this page."), 403
            return fn(u, *args, **kwargs)
        return wrapper
    return decorator


# ------------------------------------------------------------------ routes
@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "freelancer")
        # Never accept privileged roles from public registration.
        if role not in ("freelancer", "client"):
            flash("Invalid account role.", "error")
            return render_template("register.html"), 400
        if (not username or len(username) > 80 or len(email) > 254
                or not EMAIL_RE.match(email)):
            flash("Enter a valid username and email.", "error")
            return render_template("register.html"), 400
        if not password_ok(password):
            flash("Use at least 10 characters and no more than 72 UTF-8 bytes.", "error")
            return render_template("register.html"), 400

        conn = get_db()
        # One account per email address.
        if conn.execute("SELECT 1 FROM users WHERE lower(email) = ?", (email,)).fetchone():
            conn.close()
            flash("Username or email already in use.", "error")
            return render_template("register.html"), 400
        # Parameterized SQL — no injection. email_verified = 0 until the link is clicked.
        try:
            cur = conn.execute(
                "INSERT INTO users (username, email, password, role, email_verified) "
                "VALUES (?, ?, ?, ?, 0)",
                (username, email, hash_password(password), role),
            )
            conn.commit()
            uid = cur.lastrowid
        except sqlite3.IntegrityError:
            flash("Username or email already in use.", "error")
            return render_template("register.html"), 400
        finally:
            conn.close()
        append_audit(uid, "register", f"user:{uid}")
        _send_verification_link(uid, email, username)
        flash("Account created. Check your email and click the link to activate it "
              "before signing in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])   # brute-force protection (A07)
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        # Lockout check.
        now = datetime.now()
        locked = False
        if row and row["locked_until"]:
            try:
                if datetime.strptime(row["locked_until"], "%Y-%m-%d %H:%M:%S") > now:
                    locked = True
            except ValueError:
                pass

        if locked:
            conn.close()
            flash("Invalid username or password, or account temporarily unavailable.", "error")
            return render_template("login.html")

        # Identical error for unknown user vs. wrong password (A07).
        if row and verify_password(password, row["password"]):
            # Correct password but email not yet confirmed: do not log in.
            # (Only shown AFTER a correct password, so it leaks nothing to guessers.)
            if not row["email_verified"]:
                conn.close()
                append_audit(row["id"], "login_unverified_email", username)
                flash("Please verify your email first — open the link we sent you. "
                      "Need a new link? Use 'Resend verification email' below.", "error")
                return render_template("login.html")
            session.clear()
            session.permanent = True
            session["user_id"] = row["id"]
            session["login_time"] = now.strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (row["id"],),
            )
            conn.commit()
            append_audit(row["id"], f"login:{username}", username)
            conn.close()
            flash(f"Welcome, {username}.", "success")
            return redirect(url_for("home"))

        # Wrong credentials — increment attempts, lock if threshold reached.
        if row:
            attempts = (row["failed_attempts"] or 0) + 1
            # An expired lockout starts a new failure-count window.
            if row["locked_until"]:
                attempts = 1
            if attempts >= LOCKOUT_THRESHOLD:
                until = (now + timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, until, row["id"]),
                )
                flash("Invalid username or password, or account temporarily unavailable.", "error")
            else:
                conn.execute(
                    "UPDATE users SET failed_attempts = ? WHERE id = ?",
                    (attempts, row["id"]),
                )
                flash("Invalid username or password, or account temporarily unavailable.", "error")
            conn.commit()
        else:
            flash("Invalid username or password, or account temporarily unavailable.", "error")
        conn.close()
        append_audit(row["id"] if row else None, "login_failed")
    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


GENERIC_MAIL_MSG = ("If an account matches that email, we have sent it a link. "
                    "Check your inbox (and spam folder).")


@auth_bp.route("/verify/<token>")
def verify_email(token):
    row = mailer.check_token(token, "verify")
    if row is None:
        flash("This verification link is invalid, already used, or expired.", "error")
        return redirect(url_for("auth.resend_verification"))
    mailer.consume_token(row["id"])
    conn = get_db()
    conn.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (row["user_id"],))
    conn.commit()
    conn.close()
    append_audit(row["user_id"], "email_verified", f"user:{row['user_id']}")
    flash("Email verified. You can sign in now.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/verify/resend", methods=["GET", "POST"])
@limiter.limit("3 per minute", methods=["POST"])   # stop email flooding
def resend_verification():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        conn = get_db()
        row = conn.execute(
            "SELECT id, username, email FROM users WHERE lower(email) = ? AND email_verified = 0",
            (email,),
        ).fetchone()
        conn.close()
        if row:
            _send_verification_link(row["id"], row["email"], row["username"])
        flash(GENERIC_MAIL_MSG, "info")   # same answer either way (no enumeration)
        return redirect(url_for("auth.login"))
    return render_template("resend.html")


@auth_bp.route("/forgot", methods=["GET", "POST"])
@limiter.limit("3 per minute", methods=["POST"])
def forgot_password():
    """Send a one-time reset link to the account's VERIFIED email.

    v1 let anyone reset any password by typing a username. Here only the person
    who controls the inbox can reset it, and the page answers the same way
    whether the email exists or not.
    """
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        conn = get_db()
        row = conn.execute(
            "SELECT id, username, email FROM users WHERE lower(email) = ? AND email_verified = 1",
            (email,),
        ).fetchone()
        conn.close()
        if row:
            token = mailer.create_token(row["id"], "reset")
            link = url_for("auth.reset_password", token=token, _external=True)
            mailer.send_password_reset(row["email"], row["username"], link)
            append_audit(row["id"], "password_reset_requested", f"user:{row['id']}")
        flash(GENERIC_MAIL_MSG, "info")
        return redirect(url_for("auth.login"))
    return render_template("forgot.html")


@auth_bp.route("/reset/<token>", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def reset_password(token):
    row = mailer.check_token(token, "reset")
    if row is None:
        flash("This reset link is invalid, already used, or expired.", "error")
        return redirect(url_for("auth.forgot_password"))
    if request.method == "POST":
        password = request.form.get("password", "")
        if not password_ok(password):
            flash("Use at least 10 characters and no more than 72 UTF-8 bytes.", "error")
            return render_template("reset.html", token=token), 400
        mailer.consume_token(row["id"])          # one use only
        conn = get_db()
        conn.execute(
            "UPDATE users SET password = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (hash_password(password), row["user_id"]),
        )
        conn.commit()
        conn.close()
        append_audit(row["user_id"], "password_reset", f"user:{row['user_id']}")
        flash("Password changed. Sign in with your new password.", "success")
        return redirect(url_for("auth.login"))
    return render_template("reset.html", token=token)
