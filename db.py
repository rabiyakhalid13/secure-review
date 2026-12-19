import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "secure_review.db")


def get_db():
    """Open a connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row          # rows behave like dictionaries
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT UNIQUE NOT NULL,
    email           TEXT,                   -- registration now includes email
    password        TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('freelancer', 'client', 'admin')),
    failed_attempts INTEGER DEFAULT 0,      -- used by lockout in v2
    locked_until    TEXT                    -- used by lockout in v2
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
    stored_name TEXT NOT NULL,
    sha256      TEXT,                       -- used for integrity check in v2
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
    signature  TEXT                         -- tamper-evidence in v2
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    action     TEXT NOT NULL,
    time       TEXT DEFAULT CURRENT_TIMESTAMP,
    prev_hash  TEXT,                        -- hash chain in v2
    entry_hash TEXT
);
"""


def init_db():
    """Create all tables if they do not exist yet, and run lightweight migrations."""
    conn = get_db()
    conn.executescript(SCHEMA)
    # Migration: add the email column to existing users tables (v1 earlier builds).
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
    if "email" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("Database ready")