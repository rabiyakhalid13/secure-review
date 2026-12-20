"""Integration/regression tests using isolated SQLite, upload directory and keys."""
import io
import os
import re
import secrets
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import db

class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        db.DB_PATH = str(cls.root / "test.db")
        db.UPLOAD_FOLDER = str(cls.root / "uploads")
        os.environ.update(SECRET_KEY=secrets.token_hex(32),
                          ENCRYPTION_KEY=secrets.token_hex(32),
                          DEMO_MODE="false", COOKIE_SECURE="false")
        from app import app
        from auth import hash_password, limiter
        cls.app = app
        cls.app.config["TESTING"] = True
        cls.limiter = limiter
        cls.password = "test-password-only"
        cls.digest = hash_password(cls.password)

    def setUp(self):
        Path(db.DB_PATH).unlink(missing_ok=True)
        for path in Path(db.UPLOAD_FOLDER).iterdir():
            path.unlink()
        db.init_db()
        with db.get_db() as conn:
            conn.executemany("INSERT INTO users(username,email,password,role) VALUES (?,?,?,?)",
                [(name, name+"@example.test", self.digest, role)
                 for name, role in [("owner","freelancer"), ("client","client"),
                     ("outsider","freelancer"), ("otherclient","client"), ("admin","admin")]])
            conn.execute("INSERT INTO projects(title,freelancer_id,client_id) VALUES ('Private draft',1,2)")
            conn.execute("INSERT INTO files(project_id,name) VALUES (1,'draft.txt')")
        self.limiter.reset()
        self.client = self.app.test_client()

    def query(self, sql, args=()):
        with db.get_db() as conn:
            return conn.execute(sql,args).fetchall()

    def token(self, path="/login"):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        match = re.search(r'name="csrf_token" value="([^"]+)"',response.get_data(as_text=True))
        self.assertIsNotNone(match, path)
        return match.group(1)

    def post(self, path, data=None, token_path="/login", **kwargs):
        return self.client.post(path,data={**(data or {}),"csrf_token":self.token(token_path)},**kwargs)

    def sign_in_as(self, uid):
        # Authorization-focused tests use the same session fields as real login.
        with self.client.session_transaction() as session:
            session.clear()
            session["user_id"] = uid
            session["login_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def login(self, username="owner", password=None):
        return self.post("/login", {"username":username,"password":password or self.password})

    def upload(self, data=b"private draft", filename="draft.txt"):
        return self.post("/files/1/upload", {"file":(io.BytesIO(data),filename)})

    def test_public_pages_and_missing_project(self):
        for path in ("/","/login","/register","/forgot"):
            self.assertEqual(self.client.get(path).status_code,200,path)
        self.assertEqual(self.client.get("/projects").status_code,302)
        self.sign_in_as(1)
        self.assertEqual(self.client.get("/projects/999").status_code,404)
        self.assertEqual(self.client.get("/files/999/upload").status_code,404)

    def test_register_bcrypt_and_real_login(self):
        from auth import verify_password
        self.assertEqual(self.post("/register", {"username":"new","email":"new@example.test",
            "password":self.password,"role":"client"}).status_code,302)
        row = self.query("SELECT * FROM users WHERE username='new'")[0]
        self.assertNotEqual(row["password"],self.password)
        self.assertTrue(verify_password(self.password,row["password"]))
        # Email not verified yet: correct password still cannot sign in.
        self.assertEqual(row["email_verified"],0)
        self.assertEqual(self.login("new").status_code,200)
        import mailer, re as _re
        link = _re.search(r"http\S+/verify/\S+",mailer.SENT_MAIL[-1]["body"]).group(0)
        self.assertEqual(self.client.get(link).status_code,302)
        response = self.login("new")
        self.assertEqual(response.status_code,302)
        cookie = response.headers["Set-Cookie"]
        self.assertIn("HttpOnly",cookie)
        self.assertIn("SameSite=Lax",cookie)
        self.assertIn(b"Welcome back, new",self.client.get("/").data)

    def test_registration_rejects_admin_and_invalid_passwords(self):
        for role,password in (("admin",self.password),("other",self.password),
                              ("client","short"),("client","\u00e9"*40)):
            self.assertEqual(self.post("/register", {"username":"blocked","email":"blocked@example.test",
                "password":password,"role":role}).status_code,400)
        self.assertEqual(len(self.query("SELECT * FROM users")),5)

    def test_wrong_credentials_and_sql_injection_input(self):
        unknown = self.login("no-such-user","wrong")
        wrong = self.login("owner","wrong")
        injected = self.login("' OR 1=1 --","wrong")
        message = b"Invalid username or password, or account temporarily unavailable."
        for response in (unknown,wrong,injected):
            self.assertIn(message,response.data)
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id",session)

    def test_lockout_and_recovery(self):
        for _ in range(5):
            self.assertEqual(self.login("owner","wrong").status_code,200)
        row = self.query("SELECT failed_attempts,locked_until FROM users WHERE id=1")[0]
        self.assertEqual(row["failed_attempts"],5)
        self.assertIsNotNone(row["locked_until"])
        self.assertEqual(self.login().status_code,200)
        self.query("UPDATE users SET locked_until='2000-01-01 00:00:00' WHERE id=1")
        self.assertEqual(self.login("owner","wrong").status_code,200)
        self.assertEqual(self.query("SELECT failed_attempts FROM users WHERE id=1")[0][0],1)
        self.assertEqual(self.login().status_code,302)
        self.assertEqual(self.query("SELECT failed_attempts FROM users WHERE id=1")[0][0],0)

    def test_rate_limit(self):
        for _ in range(10):
            self.assertEqual(self.login("does-not-exist","wrong").status_code,200)
        self.assertEqual(self.login("does-not-exist","wrong").status_code,429)

    def test_session_expiry_missing_timestamp_and_logout(self):
        self.sign_in_as(1)
        with self.client.session_transaction() as session:
            session["login_time"] = (datetime.now()-timedelta(minutes=31)).strftime("%Y-%m-%d %H:%M:%S")
        self.assertEqual(self.client.get("/projects").status_code,302)
        with self.client.session_transaction() as session:
            session["user_id"] = 1
        self.assertEqual(self.client.get("/projects").status_code,302)
        self.assertEqual(self.login().status_code,302)
        self.assertEqual(self.client.get("/logout").status_code,405)
        self.assertEqual(self.client.post("/logout").status_code,400)
        self.assertEqual(self.post("/logout",token_path="/").status_code,302)
        self.assertEqual(self.client.get("/projects").status_code,302)

    def test_csrf_and_forgot_fail_closed(self):
        self.assertEqual(self.client.post("/login", data={"username":"owner","password":self.password}).status_code,400)
        before = self.query("SELECT password FROM users WHERE id=1")[0][0]
        # v1-style "type a username + new password" must NOT change anything:
        # /forgot now only emails a reset link to the verified address.
        self.assertEqual(self.post("/forgot", {"username":"owner","password":"different-password"}).status_code,302)
        self.assertEqual(self.query("SELECT password FROM users WHERE id=1")[0][0],before)

    def test_project_visibility(self):
        for uid in (1,2):
            self.sign_in_as(uid)
            self.assertIn(b"Private draft",self.client.get("/projects").data)
            self.assertEqual(self.client.get("/projects/1").status_code,200)
        for uid in (3,4,5):
            self.sign_in_as(uid)
            self.assertNotIn(b"Private draft",self.client.get("/projects").data)
            self.assertEqual(self.client.get("/projects/1").status_code,403)

    def test_project_creation_and_ownership(self):
        self.sign_in_as(1)
        self.assertEqual(self.client.get("/projects/new").status_code,200)
        self.post("/projects/new",{"title":"Wrong role","client_id":5})
        self.assertEqual(len(self.query("SELECT id FROM projects")),1)
        self.post("/projects/new",{"title":"New project","client_id":2})
        self.assertEqual(len(self.query("SELECT id FROM projects")),2)
        self.assertEqual(self.post("/projects/1/files",{"name":"second.txt"}).status_code,302)
        self.assertEqual(len(self.query("SELECT id FROM files")),2)
        self.sign_in_as(3)
        self.assertEqual(self.post("/projects/1/files",{"name":"unauthorized"}).status_code,403)
        self.post("/projects/1/delete")
        self.assertEqual(len(self.query("SELECT id FROM projects")),2)

    def test_upload_requires_owner_and_valid_type(self):
        for uid in (2,3,4,5):
            self.sign_in_as(uid)
            self.assertEqual(self.client.get("/files/1/upload").status_code,403)
            self.assertEqual(self.upload().status_code,403)
        self.sign_in_as(1)
        self.assertEqual(self.client.get("/files/1/upload").status_code,200)
        self.upload(b"not pdf","invalid.pdf")
        self.upload(b"script","bad.exe")
        self.assertEqual(len(self.query("SELECT id FROM file_versions")),0)
        self.assertEqual(list(Path(db.UPLOAD_FOLDER).iterdir()),[])

    def test_encrypted_upload_download_and_tamper(self):
        from crypto import sha256_bytes
        self.sign_in_as(1)
        content = b"private draft bytes"
        self.assertEqual(self.upload(content).status_code,302)
        row = self.query("SELECT * FROM file_versions")[0]
        path = Path(db.UPLOAD_FOLDER)/row["stored_name"]
        self.assertNotEqual(path.read_bytes(),content)
        self.assertEqual(row["sha256"],sha256_bytes(content))
        for uid in (1,2):
            self.sign_in_as(uid)
            self.assertEqual(self.client.get("/files/1/download?v=1").data,content)
        for uid in (3,4,5):
            self.sign_in_as(uid)
            self.assertEqual(self.client.get("/files/1/download?v=1").status_code,403)
        self.sign_in_as(2)
        blob = path.read_bytes()
        path.write_bytes(blob[:-1]+bytes([blob[-1]^1]))
        self.assertEqual(self.client.get("/files/1/download?v=1").status_code,403)

    def test_approval_comment_scope_and_integrity(self):
        self.sign_in_as(1)
        self.upload()
        for uid in (1,3,4,5):
            self.sign_in_as(uid)
            self.assertEqual(self.post("/versions/1/approve",{"status":"approved"}).status_code,403)
        self.sign_in_as(4)
        self.assertEqual(self.post("/versions/1/comment",{"text":"not allowed"}).status_code,403)
        self.sign_in_as(2)
        self.assertEqual(self.post("/versions/1/approve",{"status":"invalid"}).status_code,400)
        self.assertEqual(self.post("/versions/1/approve",{"status":"approved","text":"Looks good"}).status_code,302)
        page = self.client.get("/projects/1").data
        self.assertIn(b"Approved",page)
        self.assertIn(b"Looks good",page)
        self.query("UPDATE approvals SET signature='tampered'")
        self.assertIn(b"Approval integrity check failed",self.client.get("/projects/1").data)

    def test_full_review_workflow(self):
        self.assertEqual(self.login().status_code,302)
        self.upload(b"version one")
        self.upload(b"version two")
        self.assertEqual(self.post("/logout",token_path="/").status_code,302)
        self.assertEqual(self.login("client").status_code,302)
        self.assertEqual(self.client.get("/files/1/download?v=2").data,b"version two")
        self.post("/versions/2/approve",{"status":"approved","text":"<script>test</script>"})
        page = self.client.get("/projects/1").data
        self.assertIn(b"&lt;script&gt;test&lt;/script&gt;",page)
        self.assertNotIn(b"<script>test</script>",page)
        signature = self.query("SELECT signature FROM approvals")[0][0]
        from audit import verify_approval_token
        digest = self.query("SELECT sha256 FROM file_versions WHERE id=1")[0][0]
        self.assertFalse(verify_approval_token(1,digest,"approved",2,signature))
        self.post("/versions/2/approve",{"status":"changes_requested"})
        self.assertEqual(self.query("SELECT status FROM approvals")[0][0],"changes_requested")
        self.post("/logout",token_path="/")
        self.assertEqual(self.login().status_code,302)
        self.assertEqual(self.post("/projects/1/delete").status_code,302)
        self.assertEqual(self.query("SELECT id FROM projects"),[])
        self.assertEqual(self.query("SELECT id FROM file_versions"),[])
        self.assertEqual(list(Path(db.UPLOAD_FOLDER).iterdir()),[])

    def test_upload_request_size_limit(self):
        self.sign_in_as(1)
        response = self.upload(b"x" * (18*1024*1024))
        self.assertEqual(response.status_code,413)
        self.assertEqual(self.query("SELECT id FROM file_versions"),[])

    def test_admin_can_delete_only_unlinked_nonadmin_user(self):
        self.sign_in_as(5)
        self.post("/admin/users/1/delete")
        self.assertEqual(len(self.query("SELECT id FROM users")),5)
        self.post("/admin/users/3/delete")
        self.assertEqual(len(self.query("SELECT id FROM users")),4)
        self.assertEqual(self.query("SELECT id FROM users WHERE id=3"),[])

    def test_audit_and_admin_restrictions(self):
        from audit import append_audit, verify_audit
        for n in range(6):
            append_audit(1,"test",str(n))
        self.assertTrue(verify_audit()["ok"])
        self.assertEqual(verify_audit()["anchors"],1)
        self.sign_in_as(2)
        self.assertEqual(self.client.get("/admin").status_code,403)
        self.assertEqual(self.post("/admin/verify").status_code,403)
        self.sign_in_as(5)
        page = self.client.get("/admin")
        self.assertEqual(page.status_code,200)
        self.assertNotIn(self.digest.encode(),page.data)
        self.assertEqual(self.client.get("/admin/users/3/delete").status_code,405)
        self.assertEqual(self.client.post("/admin/users/3/delete").status_code,400)
        self.post("/admin/users/5/delete")
        self.assertEqual(len(self.query("SELECT id FROM users")),5)
        self.assertEqual(self.post("/admin/verify").status_code,302)
        self.query("UPDATE audit_log SET action='altered' WHERE id=1")
        self.assertFalse(verify_audit()["ok"])
        self.assertIn(b"Integrity failures detected",self.client.get("/admin").data)


if __name__ == "__main__":
    unittest.main()
