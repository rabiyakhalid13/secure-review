"""
projects.py  ·  Rabiya
Project CRUD + client review workflow for Secure-Review (v2).

Owns:
  - project list / create / detail / delete (delete removes physical files)
  - create file entry within a project (freelancer)
  - client comment + approve/request-changes (Innovation B content-bound HMAC)
  - project routes as a Blueprint

The review flow keeps the v1 UX (comment + one-tap approve/request-changes,
latest decision replaces prior) but every approval is now signed with an
HMAC bound to the exact file version (Innovation B) and recorded in the
tamper-evident audit log (Innovation A).
"""
import os

from flask import (
    Blueprint, render_template, request, redirect, url_for, flash, abort,
)

from db import get_db, UPLOAD_FOLDER
from audit import append_audit, issue_approval_token, verify_approval_token
from auth import current_user

projects_bp = Blueprint("projects", __name__)


# ------------------------------------------------------------------ helpers
def _pid_of_version(vid: int) -> int:
    conn = get_db()
    pid = conn.execute(
        "SELECT f.project_id FROM file_versions fv JOIN files f ON f.id = fv.file_id "
        "WHERE fv.id = ?", (vid,)
    ).fetchone()
    conn.close()
    if pid is None:
        abort(404)
    return pid["project_id"]


# ------------------------------------------------------------------ routes
@projects_bp.route("/projects")
def projects():
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))
    conn = get_db()
    rows = conn.execute(
        "SELECT p.*, u.username AS freelancer, c.username AS client "
        "FROM projects p JOIN users u ON u.id = p.freelancer_id "
        "JOIN users c ON c.id = p.client_id "
        "WHERE p.freelancer_id = ? OR p.client_id = ?", (u["id"], u["id"])
    ).fetchall()
    conn.close()
    return render_template("projects.html", user=u, projects=rows)


@projects_bp.route("/projects/new", methods=["GET", "POST"])
def new_project():
    u = current_user()
    if not u or u["role"] != "freelancer":
        return redirect(url_for("home"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        client_id = request.form.get("client_id", type=int)
        if not title or not client_id:
            flash("Title and client are required.", "error")
            return redirect(url_for("projects.new_project"))
        conn = get_db()
        if not conn.execute("SELECT id FROM users WHERE id = ? AND role = 'client'", (client_id,)).fetchone():
            conn.close()
            flash("Select a valid client.", "error")
            return redirect(url_for("projects.new_project"))
        conn.execute(
            "INSERT INTO projects (title, freelancer_id, client_id) VALUES (?, ?, ?)",
            (title, u["id"], client_id),
        )
        conn.commit()
        append_audit(u["id"], f"create_project:{title}", f"project:{title}")
        conn.close()
        flash("Project created.", "success")
        return redirect(url_for("projects.projects"))
    conn = get_db()
    clients = conn.execute("SELECT id, username FROM users WHERE role = 'client'").fetchall()
    conn.close()
    return render_template("new_project.html", user=u, clients=clients)


@projects_bp.route("/projects/<int:pid>")
def project_detail(pid):
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))
    conn = get_db()
    proj = conn.execute(
        "SELECT p.*, u.username AS freelancer, c.username AS client "
        "FROM projects p JOIN users u ON u.id = p.freelancer_id "
        "JOIN users c ON c.id = p.client_id WHERE p.id = ?", (pid,)
    ).fetchone()
    if not proj:
        conn.close()
        return render_template("error.html", user=u, code=404,
                               message="Project not found."), 404

    if u["id"] not in (proj["freelancer_id"], proj["client_id"]):
        conn.close()
        abort(403)
    files = conn.execute(
        "SELECT id, project_id, name FROM files WHERE project_id = ? ORDER BY id", (pid,)
    ).fetchall()

    files_out = []
    for f in files:
        versions = conn.execute(
            "SELECT id, version_no, sha256 FROM file_versions WHERE file_id = ? ORDER BY version_no",
            (f["id"],),
        ).fetchall()
        v_out = []
        for v in versions:
            comments = conn.execute(
                "SELECT c.id, c.user_id, c.text, c.created_at, u.username "
                "FROM comments c JOIN users u ON u.id = c.user_id "
                "WHERE c.version_id = ? ORDER BY c.id", (v["id"],)
            ).fetchall()
            approvals = conn.execute(
                "SELECT a.id, a.client_id, a.status, a.time, a.signature, u.username "
                "FROM approvals a JOIN users u ON u.id = a.client_id "
                "WHERE a.version_id = ? ORDER BY a.id", (v["id"],)
            ).fetchall()
            # Do not display altered signatures as genuine decisions.
            valid_approvals = [a for a in approvals if a["client_id"] == proj["client_id"]
                               and verify_approval_token(v["id"], v["sha256"], a["status"], a["client_id"], a["signature"])]
            v_out.append({
                "id": v["id"], "version_no": v["version_no"], "sha256": v["sha256"],
                "comments": comments, "approvals": valid_approvals,
                "invalid_approval": len(valid_approvals) != len(approvals),
            })
        files_out.append({
            "id": f["id"], "name": f["name"],
            "versions": v_out, "max_ver": len(v_out),
        })
    conn.close()
    return render_template("project.html", user=u, project=proj, files=files_out)


@projects_bp.route("/projects/<int:pid>/files", methods=["POST"])
def create_file(pid):
    """Create a new file entry inside a project (freelancer owner only).

    The actual file content is uploaded separately via /files/<fid>/upload,
    which encrypts + hashes it.
    """
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))
    if u["role"] != "freelancer":
        return render_template("error.html", user=u, code=403,
                               message="Only freelancers can add files."), 403

    conn = get_db()
    proj = conn.execute("SELECT * FROM projects WHERE id = ?", (pid,)).fetchone()
    if not proj:
        conn.close()
        return render_template("error.html", user=u, code=404,
                               message="Project not found."), 404
    if proj["freelancer_id"] != u["id"]:
        conn.close()
        return render_template("error.html", user=u, code=403,
                               message="Only the project owner can add files."), 403

    name = request.form.get("name", "").strip() or "new_file"
    conn.execute("INSERT INTO files (project_id, name) VALUES (?, ?)", (pid, name))
    conn.commit()
    append_audit(u["id"], f"create_file:{name}", f"project:{pid}")
    conn.close()
    flash("File entry created. Upload the first version next.", "success")
    return redirect(url_for("projects.project_detail", pid=pid))


@projects_bp.route("/projects/<int:pid>/delete", methods=["POST"])
def delete_project(pid):
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))
    if u["role"] != "freelancer":
        flash("Only freelancers can delete projects.", "error")
        return redirect(url_for("projects.project_detail", pid=pid))

    conn = get_db()
    proj = conn.execute("SELECT * FROM projects WHERE id = ?", (pid,)).fetchone()
    if not proj:
        conn.close()
        return redirect(url_for("projects.projects"))
    # Strict ownership check (v2 fixes v1's missing check).
    if proj["freelancer_id"] != u["id"]:
        conn.close()
        flash("Only the project owner can delete it.", "error")
        return redirect(url_for("projects.project_detail", pid=pid))

    # Collect physical blob names first so we can remove them from disk.
    fids = [r["id"] for r in conn.execute("SELECT id FROM files WHERE project_id = ?", (pid,)).fetchall()]
    disk_files = []
    if fids:
        marks = ",".join("?" for _ in fids)
        disk_files = [r["stored_name"] for r in conn.execute(
            f"SELECT stored_name FROM file_versions WHERE file_id IN ({marks})", fids
        ).fetchall()]

    # Delete dependent rows first (foreign keys enforced).
    if fids:
        marks = ",".join("?" for _ in fids)
        conn.execute(f"DELETE FROM comments WHERE version_id IN "
                     f"(SELECT id FROM file_versions WHERE file_id IN ({marks}))", fids)
        conn.execute(f"DELETE FROM approvals WHERE version_id IN "
                     f"(SELECT id FROM file_versions WHERE file_id IN ({marks}))", fids)
        conn.execute(f"DELETE FROM file_versions WHERE file_id IN ({marks})", fids)
        conn.execute(f"DELETE FROM files WHERE id IN ({marks})", fids)
    # Keep the request history, just unlink it from the deleted project.
    conn.execute("UPDATE service_requests SET project_id = NULL WHERE project_id = ?", (pid,))
    conn.execute("DELETE FROM projects WHERE id = ?", (pid,))
    conn.commit()

    # Remove physical encrypted blobs from disk.
    for name in disk_files:
        path = os.path.join(UPLOAD_FOLDER, name)
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass
    conn.close()
    append_audit(u["id"], f"delete_project:{pid}", f"project:{pid}")
    flash("Project and its files deleted.", "success")
    return redirect(url_for("projects.projects"))


# ---------------- client: comment + approve (Innovation B) ----------------
@projects_bp.route("/versions/<int:vid>/comment", methods=["POST"])
def add_comment(vid):
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))
    text = request.form.get("text", "").strip()
    if not text:
        flash("Comment text is required.", "error")
        return redirect(url_for("projects.project_detail", pid=_pid_of_version(vid)))

    # Only the assigned client (or the freelancer) may comment on a version.
    conn = get_db()
    row = conn.execute(
        "SELECT p.client_id, p.freelancer_id FROM file_versions fv "
        "JOIN files f ON f.id = fv.file_id JOIN projects p ON p.id = f.project_id "
        "WHERE fv.id = ?", (vid,)
    ).fetchone()
    if not row or u["id"] not in (row["client_id"], row["freelancer_id"]):
        conn.close()
        return render_template("error.html", user=u, code=403,
                               message="You are not allowed to comment here."), 403

    conn.execute("INSERT INTO comments (version_id, user_id, text) VALUES (?, ?, ?)",
                 (vid, u["id"], text))
    conn.commit()
    append_audit(u["id"], f"comment:{vid}", f"version:{vid}")
    conn.close()
    return redirect(url_for("projects.project_detail", pid=_pid_of_version(vid)))


@projects_bp.route("/versions/<int:vid>/approve", methods=["POST"])
def approve(vid):
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))

    status = request.form.get("status", "").strip()
    text = request.form.get("text", "").strip()
    if not status and not text:
        flash("Add a comment or pick a decision first.", "error")
        return redirect(url_for("projects.project_detail", pid=_pid_of_version(vid)))

    conn = get_db()
    # Only the assigned client may record a decision (freelancers receive it).
    own = conn.execute(
        "SELECT p.client_id, p.freelancer_id, fv.sha256, fv.file_id FROM file_versions fv "
        "JOIN files f ON f.id = fv.file_id JOIN projects p ON p.id = f.project_id "
        "WHERE fv.id = ?", (vid,)
    ).fetchone()
    if not own or u["id"] != own["client_id"]:
        conn.close()
        return render_template("error.html", user=u, code=403,
                               message="Only the assigned client can approve."), 403

    if status not in ("", "approved", "changes_requested"):
        conn.close()
        abort(400)
    if status:
        # Innovation B: content-bound HMAC signature bound to this exact version.
        signature = issue_approval_token(vid, own["sha256"], status, u["id"])
        # Latest decision replaces the prior one for this version.
        conn.execute("DELETE FROM approvals WHERE version_id = ?", (vid,))
        conn.execute(
            "INSERT INTO approvals (version_id, client_id, status, signature) VALUES (?, ?, ?, ?)",
            (vid, u["id"], status, signature),
        )
    if text:
        conn.execute("INSERT INTO comments (version_id, user_id, text) VALUES (?, ?, ?)",
                     (vid, u["id"], text))
    conn.commit()
    action = f"approve:{vid}:{status}" if status else f"comment:{vid}"
    append_audit(u["id"], action, f"version:{vid}")
    conn.close()
    flash("Decision recorded and signed with a content-bound HMAC.", "success")
    return redirect(url_for("projects.project_detail", pid=_pid_of_version(vid)))
