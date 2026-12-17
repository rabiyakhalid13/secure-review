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

Note on forgot-password: v2 still offers a self-service reset, but the new
password is bcrypt-hashed (v1 stored it in plaintext) and the route records a
tamper-evident audit entry. A full email-verification flow is a further
hardening step; here we keep it demonstrable while no longer leaking passwords.
"""
import os
import functools
from datetime import datetime, timedelta

import bcrypt
from flask import (
    Blueprint, render_template, request, redirect, url_for, session, flash,
)
from flask_limiter import Limiter

from db import get_db
from audit import append_audit

auth_bp = Blueprint("auth", __name__)

# One Limiter instance shared across the app (configured in app.py).
limiter = Limiter(key_func=lambda: request.remote_addr, default_limits=["100 per minute"])

# Lockout policy
LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 5
SESSION_TIMEOUT_MINUTES = 30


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
    return row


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
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "freelancer")

        conn = get_db()
        # Parameterized SQL — no injection.
        try:
            conn.execute(
                "INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
                (username, email, hash_password(password), role),
            )
            conn.commit()
            append_audit(0, f"register:{username}", username)
            flash("User registered (password stored as a bcrypt hash).", "success")
            return redirect(url_for("auth.login"))
        except Exception:
            flash("Username already exists.", "error")
        finally:
            conn.close()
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
            flash("Account locked due to too many attempts. Try again later.", "error")
            return render_template("login.html")

        # Identical error for unknown user vs. wrong password (A07).
        if row and verify_password(password, row["password"]):
            session.clear()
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
            if attempts >= LOCKOUT_THRESHOLD:
                until = (now + timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, until, row["id"]),
                )
                flash(f"Too many attempts. Account locked for {LOCKOUT_MINUTES} minutes.", "error")
            else:
                conn.execute(
                    "UPDATE users SET failed_attempts = ? WHERE id = ?",
                    (attempts, row["id"]),
                )
                flash("Invalid username or password.", "error")
            conn.commit()
        else:
            flash("Invalid username or password.", "error")
        conn.close()
    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@auth_bp.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    """V2 reset: bcrypt-hashed new password + tamper-evident audit entry."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        new_password = request.form.get("new_password", "")
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row:
            conn.execute(
                "UPDATE users SET password = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (hash_password(new_password), row["id"]),
            )
            conn.commit()
            append_audit(row["id"], f"forgot_password:{username}", username)
            flash(f"Password for '{username}' reset (stored as a bcrypt hash).", "info")
        else:
            flash("No account with that username.", "error")
        conn.close()
        return redirect(url_for("auth.login"))
    return render_template("forgot.html")
