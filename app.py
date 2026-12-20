"""
app.py  ·  Rabiya
Secure-Review · V2 (security-hardened) application entry point.

This is the thin wiring layer: it creates the Flask app, enables CSRF
protection (Flask-WTF), configures the rate limiter + secure session cookies,
registers the per-owner blueprints, and seeds demo data. All route logic lives
in the blueprint files (auth.py, projects.py, files.py, admin.py) and all
security primitives live in crypto.py + audit.py.

V2 vs V1 — what this file secures (see lab doc for the full CIA/OWASP mapping):
  - bcrypt password hashing, parameterized SQL, account lockout + rate limit
  - AES-256-GCM encryption at rest, SHA-256 per-version integrity
  - ownership check on download (IDOR fix), random stored filenames
  - hash-chained + Merkle-anchored audit log, content-bound approval HMAC
  - secure cookies (HttpOnly, SameSite=Lax), 30-min session timeout, CSRF
"""
import os
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask, render_template, request
from flask_wtf import CSRFProtect

from db import init_db, get_db, UPLOAD_FOLDER
from auth import auth_bp, limiter, hash_password, current_user
from projects import projects_bp
from files import files_bp
from admin import admin_bp
from service_requests import requests_bp

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key or len(app.secret_key) < 32:
    raise RuntimeError("Set a unique SECRET_KEY of at least 32 characters in .env.")

# --- secure session cookies (OWASP A07) ---
app.config.update(
    MAX_CONTENT_LENGTH=17 * 1024 * 1024,  # 16 MB file + form overhead
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "false").lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

# --- CSRF protection (OWASP A05) ---
csrf = CSRFProtect(app)

# --- rate limiter (OWASP A07) ---
limiter.init_app(app)

# --- uploads folder ---
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# --- register blueprints ---
app.register_blueprint(auth_bp)
app.register_blueprint(projects_bp)
app.register_blueprint(files_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(requests_bp)


# ------------------------------------------------------------------ routes
@app.route("/")
def home():
    u = current_user()
    return render_template("index.html", user=u)


# ------------------------------------------------------------------ error handlers
@app.errorhandler(403)
def forbidden(e):
    u = current_user()
    return render_template("error.html", user=u, code=403,
                           message="You do not have access to this page."), 403


@app.errorhandler(404)
def not_found(e):
    u = current_user()
    return render_template("error.html", user=u, code=404,
                           message="The page you requested does not exist."), 404


# ------------------------------------------------------------------ seed
def seed():
    """Create demo users on first run so the app is usable immediately."""
    conn = get_db()
    if conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"] > 0:
        conn.close()
        return
    users = [
        ("rabiya", "rabiya@example.com", "pass123", "freelancer"),
        ("talha", "talha@example.com", "pass123", "freelancer"),
        ("client1", "client1@example.com", "pass123", "client"),
        ("client2", "client2@example.com", "pass123", "client"),
        ("admin", "admin@example.com", "pass123", "admin"),
    ]
    for uname, email, pw, role in users:
        conn.execute(
            "INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
            (uname, email, hash_password(pw), role),
        )
    # one demo project so the client has something to review
    fid = conn.execute("SELECT id FROM users WHERE username='rabiya'").fetchone()["id"]
    cid = conn.execute("SELECT id FROM users WHERE username='client1'").fetchone()["id"]
    conn.execute(
        "INSERT INTO projects (title, freelancer_id, client_id) VALUES (?, ?, ?)",
        ("Logo Redesign", fid, cid),
    )
    conn.commit()
    conn.close()


init_db()
# Demo accounts are explicitly opt-in; never seed known passwords in production.
if os.getenv("DEMO_MODE", "false").lower() == "true":
    seed()


if __name__ == "__main__":
    # debug=False in v2 — no stack-trace leakage (v1 ran with debug=True).
    app.run(debug=False, host="127.0.0.1", port=5000)
