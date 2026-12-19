"""
SECURE-REVIEW  ·  V1  (deliberately INSECURE baseline)
=======================================================
This is the "before" version. It is a FULLY WORKING website but contains the
vulnerabilities listed in the project plan, so attacks can be demonstrated:

  1. Plaintext passwords stored in the DB (no hashing).
  2. f-string SQL queries  -> SQL injection.
  3. No ownership / assignment check on file download (IDOR).
  4. Files stored unencrypted and unhashed on disk.
  5. No lockout, no rate limiting.
  6. Audit log is a plain editable table (no tamper-evidence).

V2 (added later) fixes these one at a time. Do NOT use v1 as a real product.
"""
import os
from datetime import datetime
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, send_file, flash
from db import init_db, get_db

load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-secret-key-v1")
app.config["UPLOAD_FOLDER"] = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

init_db()


# ---------------------------------------------------------------- helpers
def current_user():
    """Return the logged-in user row, or None. V1: trusts the session only."""
    uid = session.get("user_id")
    if uid is None:
        return None
    conn = get_db()
    # VULNERABILITY #2: f-string SQL injection here.
    row = conn.execute(
        f"SELECT * FROM users WHERE id = {uid}"
    ).fetchone()
    conn.close()
    return row


def audit(user_id, action):
    """V1: plain audit log. No hash chain, so rows are freely editable."""
    conn = get_db()
    conn.execute(
        "INSERT INTO audit_log (user_id, action, time) VALUES (?, ?, ?)",
        (user_id, action, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    conn.close()


def seed():
    """Create demo users on first run so the app is usable immediately."""
    conn = get_db()
    if conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"] > 0:
        conn.close()
        return
    # VULNERABILITY #1: passwords stored in PLAINTEXT.
    users = [
        ("rabiya", "rabiya@example.com", "pass123", "freelancer"),
        ("talha", "talha@example.com", "pass123", "freelancer"),
        ("client1", "client1@example.com", "pass123", "client"),
        ("client2", "client2@example.com", "pass123", "client"),
        ("admin", "admin@example.com", "pass123", "admin"),
    ]
    for u, e, p, r in users:
        conn.execute(
            "INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
            (u, e, p, r),
        )
    # one demo project + a file so the client has something to review
    fid = conn.execute("SELECT id FROM users WHERE username='rabiya'").fetchone()["id"]
    cid = conn.execute("SELECT id FROM users WHERE username='client1'").fetchone()["id"]
    conn.execute(
        "INSERT INTO projects (title, freelancer_id, client_id) VALUES (?, ?, ?)",
        ("Logo Redesign", fid, cid),
    )
    conn.commit()
    conn.close()


seed()


# ---------------------------------------------------------------- routes
@app.route("/")
def home():
    u = current_user()
    return render_template("index.html", user=u)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]
        role = request.form["role"]
        conn = get_db()
        # VULNERABILITY #2: f-string SQL injection in registration.
        conn.execute(
            f"INSERT INTO users (username, email, password, role) VALUES ('{username}', '{email}', '{password}', '{role}')"
        )
        conn.commit()
        conn.close()
        audit(0, f"register:{username}")
        flash("User registered with email (password stored in plaintext).", "info")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        conn = get_db()
        # VULNERABILITY #2: f-string SQL injection in login.
        # Attack:  username = ' OR 1=1--   logs in as the FIRST user.
        row = conn.execute(
            f"SELECT * FROM users WHERE username = '{username}'"
        ).fetchone()
        conn.close()
        # VULNERABILITY #1: plaintext password comparison.
        if row and row["password"] == password:
            session["user_id"] = row["id"]
            audit(row["id"], f"login:{username}")
            flash(f"Welcome, {username}.", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    """V1 'forgot password' — INSECURE: resets a password with NO verification.
    It only asks for the username, so anyone can reset any account's password.
    This demonstrates a real flaw; v2 would require email verification + hashing."""
    if request.method == "POST":
        username = request.form["username"]
        new_password = request.form["new_password"]
        conn = get_db()
        # VULNERABILITY: f-string SQL injection + no identity verification.
        conn.execute(
            f"UPDATE users SET password = '{new_password}' WHERE username = '{username}'"
        )
        conn.commit()
        conn.close()
        audit(0, f"forgot_password:{username}")
        flash(f"Password for '{username}' reset to your new one (no verification needed in v1).", "info")
        return redirect(url_for("login"))
    return render_template("forgot.html")


@app.route("/logout")
def logout():
    session.pop("user_id", None)
    return redirect(url_for("home"))


# ---------------- freelancer: projects ----------------
@app.route("/projects")
def projects():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    conn = get_db()
    rows = conn.execute(
        "SELECT p.*, u.username AS freelancer, c.username AS client "
        "FROM projects p JOIN users u ON u.id=p.freelancer_id "
        "JOIN users c ON c.id=p.client_id"
    ).fetchall()
    conn.close()
    return render_template("projects.html", user=u, projects=rows)


@app.route("/projects/new", methods=["GET", "POST"])
def new_project():
    u = current_user()
    if not u or u["role"] != "freelancer":
        return redirect(url_for("home"))
    if request.method == "POST":
        title = request.form["title"]
        client_id = request.form["client_id"]
        conn = get_db()
        conn.execute(
            "INSERT INTO projects (title, freelancer_id, client_id) VALUES (?, ?, ?)",
            (title, u["id"], client_id),
        )
        conn.commit()
        conn.close()
        audit(u["id"], f"create_project:{title}")
        return redirect(url_for("projects"))
    conn = get_db()
    clients = conn.execute("SELECT id, username FROM users WHERE role='client'").fetchall()
    conn.close()
    return render_template("new_project.html", user=u, clients=clients)


@app.route("/projects/<int:pid>")
def project_detail(pid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    conn = get_db()
    proj = conn.execute(
        "SELECT p.*, u.username AS freelancer, c.username AS client "
        "FROM projects p JOIN users u ON u.id=p.freelancer_id "
        "JOIN users c ON c.id=p.client_id WHERE p.id=?", (pid,)
    ).fetchone()
    if not proj:
        conn.close()
        return "Project not found.", 404
    files = conn.execute(
        "SELECT id, project_id, name FROM files WHERE project_id=? ORDER BY id", (pid,)
    ).fetchall()
    # Build per-file structure: each version carries its comments and approvals,
    # so the project page can show the review trail.
    files_out = []
    for f in files:
        versions = conn.execute(
            "SELECT id, version_no FROM file_versions WHERE file_id=? ORDER BY version_no",
            (f["id"],),
        ).fetchall()
        v_out = []
        for v in versions:
            comments = conn.execute(
                "SELECT c.id, c.user_id, c.text, c.created_at, u.username "
                "FROM comments c JOIN users u ON u.id=c.user_id "
                "WHERE c.version_id=? ORDER BY c.id",
                (v["id"],),
            ).fetchall()
            approvals = conn.execute(
                "SELECT a.id, a.client_id, a.status, a.time, u.username "
                "FROM approvals a JOIN users u ON u.id=a.client_id "
                "WHERE a.version_id=? ORDER BY a.id",
                (v["id"],),
            ).fetchall()
            v_out.append({
                "id": v["id"], "version_no": v["version_no"],
                "comments": comments, "approvals": approvals,
            })
        files_out.append({
            "id": f["id"], "name": f["name"],
            "versions": v_out, "max_ver": len(v_out),
        })
    conn.close()
    return render_template("project.html", user=u, project=proj, files=files_out)


# ---------------- freelancer: upload a brand-new file to a project ----------------
@app.route("/projects/<int:pid>/file", methods=["POST"])
def upload_new_file(pid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    f = request.files["file"]
    # VULNERABILITY #4: saved with ORIGINAL name, unencrypted and unhashed.
    save_path = os.path.join(app.config["UPLOAD_FOLDER"], f.filename)
    f.save(save_path)
    conn = get_db()
    # VULNERABILITY #2: f-string SQL injection when creating the file row.
    conn.execute(
        f"INSERT INTO files (project_id, name) VALUES ({pid}, '{f.filename}')"
    )
    fid = conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    conn.execute(
        "INSERT INTO file_versions (file_id, version_no, stored_name) VALUES (?, 1, ?)",
        (fid, f.filename),
    )
    conn.commit()
    conn.close()
    audit(u["id"], f"upload_file:{f.filename}")
    flash(f"File '{f.filename}' added to this project.", "success")
    return redirect(url_for("project_detail", pid=pid))


# ---------------- freelancer: delete their own project ----------------
@app.route("/projects/<int:pid>/delete", methods=["POST"])
def delete_project(pid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    conn = get_db()
    proj = conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
    if not proj:
        conn.close()
        flash("Project not found.", "error")
        return redirect(url_for("projects"))
    if u["role"] != "freelancer":
        conn.close()
        flash("Only freelancers can delete projects.", "error")
        return redirect(url_for("project_detail", pid=pid))
    # VULNERABILITY: no strict ownership check in v1 — any freelancer can delete
    # any project. v2 would verify proj['freelancer_id'] == u['id'].
    # Collect the physical file names first so we can remove them from disk too.
    fids = [r["id"] for r in conn.execute(
        "SELECT id FROM files WHERE project_id=?", (pid,)).fetchall()]
    disk_files = []
    if fids:
        marks = ",".join("?" for _ in fids)
        disk_files = [r["stored_name"] for r in conn.execute(
            f"SELECT stored_name FROM file_versions WHERE file_id IN ({marks})", fids
        ).fetchall()]
    # Delete dependent rows first (foreign keys are enforced).
    if fids:
        marks = ",".join("?" for _ in fids)
        conn.execute(f"DELETE FROM comments WHERE version_id IN "
                     f"(SELECT id FROM file_versions WHERE file_id IN ({marks}))", fids)
        conn.execute(f"DELETE FROM approvals WHERE version_id IN "
                     f"(SELECT id FROM file_versions WHERE file_id IN ({marks}))", fids)
        conn.execute(f"DELETE FROM file_versions WHERE file_id IN ({marks})", fids)
        conn.execute(f"DELETE FROM files WHERE id IN ({marks})", fids)
    # VULNERABILITY #2: f-string SQL for the delete itself.
    conn.execute(f"DELETE FROM projects WHERE id = {pid}")
    conn.commit()
    # Remove the physical files from the uploads folder so they don't linger.
    for name in disk_files:
        path = os.path.join(app.config["UPLOAD_FOLDER"], name)
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass
    conn.close()
    audit(u["id"], f"delete_project:{pid}")
    flash("Project and its files deleted.", "success")
    return redirect(url_for("projects"))


# ---------------- freelancer: upload a new version ----------------
@app.route("/files/<int:fid>/upload", methods=["GET", "POST"])
def upload_version(fid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    if request.method == "POST":
        f = request.files["file"]
        # VULNERABILITY #4: saved with ORIGINAL name, unencrypted, unhashed.
        save_path = os.path.join(app.config["UPLOAD_FOLDER"], f.filename)
        f.save(save_path)
        conn = get_db()
        max_ver = conn.execute(
            "SELECT COALESCE(MAX(version_no),0)+1 AS nv FROM file_versions WHERE file_id=?", (fid,)
        ).fetchone()["nv"]
        conn.execute(
            "INSERT INTO file_versions (file_id, version_no, stored_name) VALUES (?, ?, ?)",
            (fid, max_ver, f.filename),
        )
        conn.commit()
        conn.close()
        audit(u["id"], f"upload:{f.filename}")
        flash(f"Version {max_ver} uploaded.", "success")
        return redirect(url_for("project_detail", pid=_pid_of(fid)))
    return render_template("upload.html", user=u, fid=fid)


def _pid_of(fid):
    conn = get_db()
    pid = conn.execute("SELECT project_id FROM files WHERE id=?", (fid,)).fetchone()["project_id"]
    conn.close()
    return pid


# ---------------- download (VULNERABILITY #3: no ownership check) ----------------
@app.route("/files/<int:fid>/download")
def download(fid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    conn = get_db()
    ver = request.args.get("v", default=1, type=int)
    row = conn.execute(
        "SELECT fv.stored_name FROM file_versions fv WHERE fv.file_id=? AND fv.version_no=?",
        (fid, ver),
    ).fetchone()
    conn.close()
    if not row:
        return "Version not found", 404
    # BUG: no check that `u` is the assigned client of this file's project.
    # Anyone logged in can change fid/v and download any client's file (IDOR).
    return send_file(os.path.join(app.config["UPLOAD_FOLDER"], row["stored_name"]),
                     as_attachment=True, download_name=row["stored_name"])


# ---------------- client: comment + approve ----------------
@app.route("/versions/<int:vid>/comment", methods=["POST"])
def add_comment(vid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    text = request.form["text"]
    conn = get_db()
    conn.execute(
        "INSERT INTO comments (version_id, user_id, text) VALUES (?, ?, ?)",
        (vid, u["id"], text),
    )
    conn.commit()
    conn.close()
    audit(u["id"], f"comment:{vid}")
    return redirect(url_for("project_detail", pid=_pid_of_version(vid)))


@app.route("/versions/<int:vid>/approve", methods=["POST"])
def approve(vid):
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    # Either a decision (approved / changes_requested) OR a comment, or both.
    status = request.form.get("status", "").strip()
    text = request.form.get("text", "").strip()
    if not status and not text:
        flash("Add a comment or pick a decision first.", "error")
        return redirect(url_for("project_detail", pid=_pid_of_version(vid)))
    conn = get_db()
    if status:
        # V1: the LATEST decision REPLACES the previous one for this version, so a
        # client can approve then request changes without stacking both. Plain
        # status, no binding to file bytes.
        conn.execute("DELETE FROM approvals WHERE version_id=?", (vid,))
        conn.execute(
            "INSERT INTO approvals (version_id, client_id, status) VALUES (?, ?, ?)",
            (vid, u["id"], status),
        )
    if text:
        # A comment can be submitted alone, or together with a decision.
        conn.execute(
            "INSERT INTO comments (version_id, user_id, text) VALUES (?, ?, ?)",
            (vid, u["id"], text),
        )
    conn.commit()
    conn.close()
    action = f"approve:{vid}:{status}" if status else f"comment:{vid}"
    audit(u["id"], action)
    return redirect(url_for("project_detail", pid=_pid_of_version(vid)))


def _pid_of_version(vid):
    conn = get_db()
    pid = conn.execute(
        "SELECT f.project_id FROM file_versions fv JOIN files f ON f.id=fv.file_id WHERE fv.id=?",
        (vid,),
    ).fetchone()["project_id"]
    conn.close()
    return pid


# ---------------- admin: manage users + audit log ----------------
@app.route("/admin")
def admin():
    u = current_user()
    if not u or u["role"] != "admin":
        return redirect(url_for("home"))
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()
    logs = conn.execute("SELECT * FROM audit_log ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("admin.html", user=u, users=users, logs=logs)


@app.route("/admin/log/<int:lid>/edit", methods=["POST"])
def edit_log(lid):
    u = current_user()
    if not u or u["role"] != "admin":
        return redirect(url_for("home"))
    action = request.form["action"]
    conn = get_db()
    # VULNERABILITY #6: audit log is freely editable, no tamper-evidence.
    conn.execute("UPDATE audit_log SET action=? WHERE id=?", (action, lid))
    conn.commit()
    conn.close()
    return redirect(url_for("admin"))


@app.route("/admin/log/<int:lid>/delete", methods=["POST"])
def delete_log(lid):
    u = current_user()
    if not u or u["role"] != "admin":
        return redirect(url_for("home"))
    conn = get_db()
    # VULNERABILITY #6: audit log is freely deletable, no tamper-evidence.
    conn.execute("DELETE FROM audit_log WHERE id=?", (lid,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin"))


@app.route("/admin/users/<int:uid>/delete")
def delete_user(uid):
    u = current_user()
    if not u or u["role"] != "admin":
        return redirect(url_for("home"))
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id=?", (uid,))
    conn.commit()
    conn.close()
    audit(u["id"], f"delete_user:{uid}")
    return redirect(url_for("admin"))


if __name__ == "__main__":
    # VULNERABILITY: debug=True leaks stack traces in production.
    app.run(debug=True, host="0.0.0.0", port=5000)
