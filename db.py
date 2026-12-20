"""
db.py  ·  Rabiya
SQLite schema + connection helpers for Secure-Review (v2).

Tables carry the columns the v2 security layer needs:
  - users.failed_attempts / locked_until   -> account lockout (Wajid)
  - file_versions.sha256                    -> per-version integrity (Talha)
  - approvals.signature                     -> content-bound approval HMAC (Talha, Innovation B)
  - audit_log.prev_hash / entry_hash        -> hash chain (Talha, Innovation A)
  - audit_log.target                        -> entity the action binds to (hash input)
  - audit_anchors                          -> Merkle anchors every N entries (Innovation A)
  - users.email_verified + email_tokens     -> email verification / password reset (Talha)
  - service_requests                        -> client asks a freelancer for work (Talha)
"""
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "secure_review.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")


def get_db():
    """Open a connection to the SQLite database (rows behave like dicts)."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT UNIQUE NOT NULL,
    email           TEXT,
    password        TEXT NOT NULL,                 -- bcrypt hash in v2
    role            TEXT NOT NULL CHECK (role IN ('freelancer', 'client', 'admin')),
    failed_attempts INTEGER DEFAULT 0,             -- lockout (v2)
    locked_until    TEXT,                           -- lockout (v2)
    email_verified  INTEGER DEFAULT 1               -- 0 until the email link is clicked (v2)
);

CREATE TABLE IF NOT EXISTS projects (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    title         TEXT NOT NULL,
    freelancer_id INTEGER NOT NULL REFERENCES users(id),
    client_id     INTEGER NOT NULL REFERENCES users(id),
    created_at    TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS files (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    name       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_versions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id     INTEGER NOT NULL REFERENCES files(id),
    version_no  INTEGER NOT NULL,
    stored_name TEXT NOT NULL,                      -- random uuid name (v2)
    sha256      TEXT,                               -- per-version integrity (v2)
    uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL REFERENCES file_versions(id),
    user_id    INTEGER NOT NULL REFERENCES users(id),
    text       TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS approvals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL REFERENCES file_versions(id),
    client_id  INTEGER NOT NULL REFERENCES users(id),
    status     TEXT NOT NULL CHECK (status IN ('approved', 'changes_requested')),
    time       TEXT DEFAULT CURRENT_TIMESTAMP,
    signature  TEXT                                 -- content-bound HMAC (v2)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    action     TEXT NOT NULL,
    time       TEXT DEFAULT CURRENT_TIMESTAMP,
    target     TEXT,                                -- entity the action binds to (v2)
    prev_hash  TEXT,                                -- hash chain (v2)
    entry_hash TEXT                                 -- hash chain (v2)
);

CREATE TABLE IF NOT EXISTS email_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL CHECK (purpose IN ('verify', 'reset')),
    token_hash  TEXT NOT NULL,                      -- SHA-256 of the token, never the token
    expires_at  TEXT NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS service_requests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id     INTEGER NOT NULL REFERENCES users(id),
    freelancer_id INTEGER NOT NULL REFERENCES users(id),
    title         TEXT NOT NULL,
    details       TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'accepted', 'declined', 'cancelled')),
    project_id    INTEGER REFERENCES projects(id),  -- set when accepted
    created_at    TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_anchors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    block_no    INTEGER NOT NULL,
    start_id    INTEGER NOT NULL,
    end_id      INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,                      -- Merkle anchor (v2)
    created_at  TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


def init_db():
    """Create all tables if they do not exist yet and run lightweight migrations."""
    conn = get_db()
    conn.executescript(SCHEMA)

    # Migration: add the email column to users tables created by earlier v1 builds.
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
    if "email" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
    # Migration: accounts that existed before email verification count as verified.
    if "email_verified" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 1")

    # Migration: add the target column to audit_log tables created by earlier v1 builds.
    acols = [r["name"] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()]
    if "target" not in acols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN target TEXT")

    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("Database ready")
