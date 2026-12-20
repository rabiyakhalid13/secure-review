"""Tests for Talha's v2 work: upload types, email verification / reset,
keyed audit chain, and client service requests.

Run:  python -m unittest discover -s tests -v
"""
import io
import json
import os
import re
import secrets
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import db


class TalhaFeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        root = Path(cls.tmp.name)
        db.DB_PATH = str(root / "talha.db")
        db.UPLOAD_FOLDER = str(root / "uploads")
        os.makedirs(db.UPLOAD_FOLDER, exist_ok=True)
        os.environ.update(SECRET_KEY=secrets.token_hex(32),
                          ENCRYPTION_KEY=secrets.token_hex(32),
                          DEMO_MODE="false", COOKIE_SECURE="false", SMTP_HOST="")
        from app import app
        from auth import hash_password, limiter
        cls.app = app
        cls.app.config["TESTING"] = True
        cls.limiter = limiter
        cls.password = "test-password-only"
        cls.digest = hash_password(cls.password)

    def setUp(self):
        import files  # files.py captured UPLOAD_FOLDER at import time
        files.UPLOAD_FOLDER = db.UPLOAD_FOLDER
        Path(db.DB_PATH).unlink(missing_ok=True)
        Path(db.DB_PATH + ".audit-head.json").unlink(missing_ok=True)
        for p in Path(db.UPLOAD_FOLDER).iterdir():
            p.unlink()
        db.init_db()
        with db.get_db() as conn:
            conn.executemany(
                "INSERT INTO users(username,email,password,role) VALUES (?,?,?,?)",
                [(n, n + "@example.test", self.digest, r) for n, r in
                 [("owner", "freelancer"), ("client", "client"), ("outsider", "freelancer"),
                  ("otherclient", "client"), ("admin", "admin")]])
            conn.execute("INSERT INTO projects(title,freelancer_id,client_id) VALUES ('P',1,2)")
            conn.execute("INSERT INTO files(project_id,name) VALUES (1,'draft')")
        self.limiter.reset()
        import mailer
        mailer.SENT_MAIL.clear()
        self.client = self.app.test_client()

    # ---------------- helpers
    def q(self, sql, args=()):
        with db.get_db() as conn:
            return conn.execute(sql, args).fetchall()

    def token(self, path="/login"):
        r = self.client.get(path)
        return re.search(r'name="csrf_token" value="([^"]+)"', r.get_data(as_text=True)).group(1)

    def post(self, path, data=None, token_path="/login", **kw):
        return self.client.post(path, data={**(data or {}), "csrf_token": self.token(token_path)}, **kw)

    def sign_in_as(self, uid):
        with self.client.session_transaction() as s:
            s.clear()
            s["user_id"] = uid
            s["login_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def upload(self, data, filename):
        self.sign_in_as(1)
        return self.post("/files/1/upload", {"file": (io.BytesIO(data), filename)},
                         token_path="/files/1/upload")

    def last_link(self, kind):
        import mailer
        return re.search(rf"http\S+/{kind}/\S+", mailer.SENT_MAIL[-1]["body"]).group(0)

    # ---------------- 1. upload types
    def test_ai_and_design_video_files_accepted(self):
        samples = {
            "logo.ai": b"%PDF-1.6 illustrator",
            "anim.gif": b"GIF89a....",
            "reel.mp4": b"\x00\x00\x00\x18ftypmp42....",
            "clip.mov": b"\x00\x00\x00\x14ftypqt  ....",
            "art.psd": b"8BPS\x00\x01",
            "notes.txt": "plain UTF-8 text ✓".encode(),
            "photo.webp": b"RIFF\x00\x00\x00\x00WEBPVP8 ",
        }
        for name, data in samples.items():
            self.upload(data, name)
        self.assertEqual(len(self.q("SELECT * FROM file_versions")), len(samples))

    def test_disguised_and_dangerous_files_rejected(self):
        bad = {
            "evil.ai": b"MZ\x90\x00 windows exe",          # exe renamed to .ai
            "evil.txt": b"MZ\x00\x00binary",                # binary as .txt
            "evil.webp": b"RIFF\x00\x00\x00\x00WAVEfmt ",   # WAV pretending to be WEBP
            "evil.svg": b"<svg><script>alert(1)</script>",  # scripts not allowed
            "evil.exe": b"MZ",
        }
        for name, data in bad.items():
            self.upload(data, name)
        self.assertEqual(len(self.q("SELECT * FROM file_versions")), 0)

    # ---------------- 2. email verification + reset
    def register(self, name="newbie", email="newbie@example.test"):
        return self.post("/register", {"username": name, "email": email,
                                       "password": self.password, "role": "client"},
                         token_path="/register")

    def login(self, name):
        return self.post("/login", {"username": name, "password": self.password})

    def test_fake_email_cannot_login_until_link_clicked(self):
        self.assertEqual(self.register().status_code, 302)
        self.assertEqual(self.login("newbie").status_code, 200)       # blocked
        link = self.last_link("verify")
        # The database never stores the raw token, only its SHA-256.
        raw = link.rsplit("/", 1)[1]
        self.assertFalse(self.q("SELECT * FROM email_tokens WHERE token_hash=?", (raw,)))
        self.client.get(link)
        self.assertEqual(self.login("newbie").status_code, 302)       # allowed now
        # Link is single use.
        self.client.get(link)
        self.assertEqual(self.q("SELECT COUNT(*) FROM email_tokens WHERE used=0")[0][0], 0)

    def test_invalid_email_and_duplicate_email_rejected(self):
        self.assertEqual(self.register("a", "not-an-email").status_code, 400)
        self.assertEqual(self.register("b", "owner@example.test").status_code, 400)

    def test_expired_verification_link_rejected(self):
        self.register()
        link = self.last_link("verify")
        past = (datetime.now() - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")
        with db.get_db() as conn:
            conn.execute("UPDATE email_tokens SET expires_at=?", (past,))
        self.client.get(link)
        self.assertEqual(self.q("SELECT email_verified FROM users WHERE username='newbie'")[0][0], 0)

    def test_password_reset_by_email_only(self):
        import mailer
        # Unknown email: same message, no mail sent (no account enumeration).
        r1 = self.post("/forgot", {"email": "nobody@example.test"}, token_path="/forgot",
                       follow_redirects=True)
        self.assertEqual(len(mailer.SENT_MAIL), 0)
        r2 = self.post("/forgot", {"email": "owner@example.test"}, token_path="/forgot",
                       follow_redirects=True)
        self.assertEqual(len(mailer.SENT_MAIL), 1)
        self.assertIn(b"If an account matches", r1.data)
        self.assertIn(b"If an account matches", r2.data)
        link = self.last_link("reset")
        path = link.split("localhost", 1)[1]
        self.post(path, {"password": "brand-new-password"}, token_path=path)
        self.assertEqual(self.post("/login", {"username": "owner",
                         "password": "brand-new-password"}).status_code, 302)
        # Reused reset link does nothing.
        r = self.client.get(path)
        self.assertEqual(r.status_code, 302)

    # ---------------- 3. keyed audit chain
    def test_audit_chain_is_keyed_and_detects_tail_deletion(self):
        from audit import append_audit, verify_audit
        from crypto import sha256_bytes
        for n in range(7):
            append_audit(1, "act", str(n))
        self.assertTrue(verify_audit()["ok"])
        # Attacker with DB access edits row 7 and recomputes a plain SHA-256: caught.
        row = self.q("SELECT * FROM audit_log WHERE id=7")[0]
        forged = sha256_bytes(f"{row['prev_hash']}|1|EDITED|6|{row['time']}".encode())
        with db.get_db() as conn:
            conn.execute("UPDATE audit_log SET action='EDITED', entry_hash=? WHERE id=7", (forged,))
        self.assertFalse(verify_audit()["ok"])
        # Deleting the newest rows (nothing after them to break) is caught too.
        with db.get_db() as conn:
            conn.execute("DELETE FROM audit_log WHERE id >= 6")
        errors = verify_audit()["errors"]
        self.assertTrue(any("newest entries deleted" in e for e in errors), errors)

    def test_audit_head_file_tamper_detected(self):
        from audit import append_audit, verify_audit
        append_audit(1, "x")
        head_path = db.DB_PATH + ".audit-head.json"
        data = json.loads(Path(head_path).read_text())
        data["count"] = 0
        Path(head_path).write_text(json.dumps(data))
        self.assertFalse(verify_audit()["ok"])

    # ---------------- 4. service requests
    def make_request(self, client_uid=2, freelancer_id=1):
        self.sign_in_as(client_uid)
        return self.post("/requests/new", {"freelancer_id": freelancer_id, "title": "Reel",
                                           "details": "30s product reel"},
                         token_path="/requests/new")

    def test_client_request_accept_creates_project(self):
        self.assertEqual(self.make_request().status_code, 302)
        rid = self.q("SELECT id FROM service_requests")[0][0]
        # Wrong freelancer (IDOR attempt) gets 404 and nothing changes.
        self.sign_in_as(3)
        self.assertEqual(self.post(f"/requests/{rid}/accept", token_path="/requests").status_code, 404)
        self.assertEqual(self.q("SELECT status FROM service_requests")[0][0], "pending")
        # The right freelancer accepts -> project for that client.
        self.sign_in_as(1)
        self.post(f"/requests/{rid}/accept", token_path="/requests")
        req = self.q("SELECT * FROM service_requests")[0]
        self.assertEqual(req["status"], "accepted")
        proj = self.q("SELECT * FROM projects WHERE id=?", (req["project_id"],))[0]
        self.assertEqual((proj["freelancer_id"], proj["client_id"]), (1, 2))
        # Second accept does not create a second project.
        self.post(f"/requests/{rid}/accept", token_path="/requests")
        self.assertEqual(len(self.q("SELECT * FROM projects")), 2)

    def test_request_roles_and_decline_cancel(self):
        self.sign_in_as(1)   # freelancer cannot create requests
        self.assertEqual(self.client.get("/requests/new").status_code, 403)
        self.sign_in_as(5)   # admin cannot see client business
        self.assertEqual(self.client.get("/requests").status_code, 403)
        self.make_request()
        self.make_request()
        r1, r2 = [r[0] for r in self.q("SELECT id FROM service_requests ORDER BY id")]
        self.sign_in_as(4)   # other client cannot cancel someone else's request
        self.assertEqual(self.post(f"/requests/{r1}/cancel", token_path="/requests").status_code, 404)
        self.sign_in_as(2)
        self.post(f"/requests/{r1}/cancel", token_path="/requests")
        self.sign_in_as(1)
        self.post(f"/requests/{r2}/decline", token_path="/requests")
        self.assertEqual([r[0] for r in self.q("SELECT status FROM service_requests ORDER BY id")],
                         ["cancelled", "declined"])
        # Request to a non-freelancer is rejected.
        self.assertEqual(self.make_request(freelancer_id=4).status_code, 400)


if __name__ == "__main__":
    unittest.main()
