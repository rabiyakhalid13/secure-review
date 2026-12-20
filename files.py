"""
files.py  ·  Rabiya
File storage, upload, and download for Secure-Review (v2).

Owns (OWASP 2025 A01 / A04 / A05 / A08):
  - random UUID stored filenames (no original name on disk)
  - magic-byte + extension + size validation before storing
  - AES-256-GCM encryption at rest (via crypto.py)
  - SHA-256 per-version integrity, re-verified on download
  - owns_file_version(): ownership check that closes the v1 IDOR hole
  - upload / download routes (as a Blueprint)
"""
import os
import uuid

from flask import (
    Blueprint, render_template, request, redirect, url_for, flash,
    Response, abort,
)

from db import get_db, UPLOAD_FOLDER
from crypto import (
    encrypt_bytes, decrypt_file, sha256_bytes,
    extension_allowed, check_magic, MAX_FILE_SIZE, allowed_types_label,
)
from audit import append_audit
from auth import current_user

files_bp = Blueprint("files", __name__)


# ------------------------------------------------------------------ helpers
def owns_file_version(user, fid: int, ver: int) -> bool:
    """Return True if `user` may download file `fid` version `ver`.

    Per the project's ownership model, a file may be downloaded by the
    ASSIGNED CLIENT or the FREELANCER who owns the project. Other clients and
    admins are denied — this is the IDOR fix (A01). Admin may read the audit
    log but not open client files.
    """
    conn = get_db()
    row = conn.execute(
        "SELECT p.freelancer_id, p.client_id FROM file_versions fv "
        "JOIN files f ON f.id = fv.file_id "
        "JOIN projects p ON p.id = f.project_id "
        "WHERE fv.file_id = ? AND fv.version_no = ?",
        (fid, ver),
    ).fetchone()
    conn.close()
    if not row:
        return False
    return user["id"] in (row["freelancer_id"], row["client_id"])


def _pid_of(fid: int) -> int:
    conn = get_db()
    pid = conn.execute("SELECT project_id FROM files WHERE id = ?", (fid,)).fetchone()["project_id"]
    conn.close()
    return pid


def _pid_of_version(vid: int) -> int:
    conn = get_db()
    pid = conn.execute(
        "SELECT f.project_id FROM file_versions fv JOIN files f ON f.id = fv.file_id "
        "WHERE fv.id = ?", (vid,)
    ).fetchone()["project_id"]
    conn.close()
    return pid


def _is_owner_or_client(user, pid: int) -> bool:
    """True if user is the freelancer owner or the assigned client of project pid."""
    conn = get_db()
    row = conn.execute("SELECT freelancer_id, client_id FROM projects WHERE id = ?", (pid,)).fetchone()
    conn.close()
    return bool(row) and user["id"] in (row["freelancer_id"], row["client_id"])


# ------------------------------------------------------------------ routes
@files_bp.route("/files/<int:fid>/upload", methods=["GET", "POST"])
def upload_version(fid):
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))

    # Only the project owner (freelancer) uploads new versions.
    conn = get_db()
    project = conn.execute(
        "SELECT p.id, p.freelancer_id FROM files f JOIN projects p ON p.id = f.project_id WHERE f.id = ?", (fid,)
    ).fetchone()
    conn.close()
    if project is None:
        abort(404)
    pid = project["id"]
    if u["role"] != "freelancer" or project["freelancer_id"] != u["id"]:
        return render_template("error.html", user=u, code=403,
                               message="Only the freelancer owner can upload versions."), 403

    if request.method == "POST":
        f = request.files.get("file")
        if not f or not f.filename:
            flash("Choose a file to upload.", "error")
            return redirect(url_for("files.upload_version", fid=fid))

        ext = os.path.splitext(f.filename)[1].lstrip(".").lower()
        if not extension_allowed(f.filename):
            flash(f"File type .{ext or '?'} is not allowed. Allowed: {allowed_types_label()}", "error")
            return redirect(url_for("files.upload_version", fid=fid))

        # Read + validate magic bytes before writing anything to disk.
        data = f.read()
        if len(data) > MAX_FILE_SIZE:
            flash("File exceeds the 16 MB size limit.", "error")
            return redirect(url_for("files.upload_version", fid=fid))
        if not check_magic(data, ext):
            flash("File content does not match its declared type.", "error")
            return redirect(url_for("files.upload_version", fid=fid))

        # Random stored filename; original name never touches disk.
        stored_name = f"{uuid.uuid4().hex}.{ext}"
        tmp_path = os.path.join(UPLOAD_FOLDER, stored_name)
        # Encrypt in memory before writing to the application upload directory.
        with open(tmp_path, "xb") as fh:
            fh.write(encrypt_bytes(data))
        sha = sha256_bytes(data)

        conn = get_db()
        max_ver = conn.execute(
            "SELECT COALESCE(MAX(version_no), 0) + 1 AS nv FROM file_versions WHERE file_id = ?",
            (fid,),
        ).fetchone()["nv"]
        conn.execute(
            "INSERT INTO file_versions (file_id, version_no, stored_name, sha256) VALUES (?, ?, ?, ?)",
            (fid, max_ver, stored_name, sha),
        )
        conn.commit()
        conn.close()
        append_audit(u["id"], f"upload:{stored_name}", f"file:{fid}:v{max_ver}")
        flash(f"Version {max_ver} uploaded (encrypted + SHA-256 recorded).", "success")
        return redirect(url_for("projects.project_detail", pid=pid))

    return render_template("upload.html", user=u, fid=fid,
                           allowed=allowed_types_label())


@files_bp.route("/files/<int:fid>/download")
def download(fid):
    u = current_user()
    if not u:
        return redirect(url_for("auth.login"))

    ver = request.args.get("v", default=1, type=int)

    # IDOR fix: ownership check BEFORE serving bytes (A01).
    if not owns_file_version(u, fid, ver):
        return render_template("error.html", user=u, code=403,
                               message="You are not assigned to download this file."), 403

    conn = get_db()
    row = conn.execute(
        "SELECT fv.stored_name, fv.sha256, f.name FROM file_versions fv "
        "JOIN files f ON f.id = fv.file_id "
        "WHERE fv.file_id = ? AND fv.version_no = ?",
        (fid, ver),
    ).fetchone()
    conn.close()
    if not row:
        return "Version not found.", 404

    blob_path = os.path.join(UPLOAD_FOLDER, row["stored_name"])
    if not os.path.exists(blob_path):
        return "File blob missing from disk.", 404

    # Decrypt + re-verify SHA-256 against the stored digest (Integrity / A08).
    try:
        plaintext = decrypt_file(blob_path)
    except Exception:
        return "File could not be decrypted (corrupted or tampered).", 403

    if sha256_bytes(plaintext) != row["sha256"]:
        append_audit(u["id"], f"integrity_fail:{fid}:v{ver}", f"file:{fid}:v{ver}")
        return "Integrity check failed: file hash mismatch.", 403

    # Return the exact decrypted bytes. Using a direct Response avoids
    # send_file quirks with in-memory buffers and guarantees byte-for-byte
    # fidelity (the test compares rd.content == original bytes).
    from urllib.parse import quote
    cd = f"attachment; filename*=UTF-8''{quote(row['name'])}"
    return Response(plaintext, mimetype="application/octet-stream",
                    headers={"Content-Disposition": cd})
