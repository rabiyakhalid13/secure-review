"""
admin.py  ·  Rabiya
Admin panel for Secure-Review (v2).

Owns:
  - admin dashboard (user list, no plaintext password display)
  - tamper-evident audit log view (read-only — v1's edit/delete is REMOVED)
  - verify-chain button: runs Innovation A hash-chain + Merkle anchor verification
  - admin routes as a Blueprint

V1 let the admin freely edit/delete audit rows (vulnerability #6). In v2 the
audit log is hash-chained and Merkle-anchored, so editing or deleting a row
breaks the chain and the verify button reports it. Admin can READ the audit
log but cannot MODIFY it.
"""
import sqlite3
from flask import (
    Blueprint, render_template, request, redirect, url_for, flash,
)

from db import get_db
from audit import append_audit, verify_audit, get_audit_log
from auth import current_user

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/admin")
def admin():
    u = current_user()
    if not u or u["role"] != "admin":
        return render_template("error.html", user=u, code=403,
                               message="Admin access only."), 403

    conn = get_db()
    users = conn.execute(
        "SELECT id, username, email, role, failed_attempts, locked_until FROM users"
    ).fetchall()
    conn.close()

    logs = get_audit_log(limit=200)
    verification = verify_audit()

    return render_template(
        "admin.html", user=u, users=users, logs=logs,
        verification=verification,
    )


@admin_bp.route("/admin/verify", methods=["POST"])
def verify_chain():
    """Run the Innovation A audit-chain verification on demand."""
    u = current_user()
    if not u or u["role"] != "admin":
        return render_template("error.html", user=u, code=403,
                               message="Admin access only."), 403

    verification = verify_audit()
    append_audit(u["id"], f"verify_chain:{'ok' if verification['ok'] else 'failed'}",
                 "audit")
    if verification["ok"]:
        flash(f"Audit chain OK — {verification['entries']} entries, "
              f"{verification['anchors']} Merkle anchors verified.", "success")
    else:
        flash(f"Audit chain BROKEN — {len(verification['errors'])} issue(s): "
              f"{'; '.join(verification['errors'][:3])}", "error")
    return redirect(url_for("admin.admin"))


@admin_bp.route("/admin/users/<int:uid>/delete", methods=["POST"])
def delete_user(uid):
    u = current_user()
    if not u or u["role"] != "admin":
        return redirect(url_for("home"))
    if uid == u["id"]:
        flash("You cannot delete your own administrator account.", "error")
        return redirect(url_for("admin.admin"))
    conn = get_db()
    try:
        cur = conn.execute("DELETE FROM users WHERE id = ? AND role != 'admin'", (uid,))
        if not cur.rowcount:
            flash("No deletable user found.", "error")
            return redirect(url_for("admin.admin"))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        flash("User has related project or review records.", "error")
        return redirect(url_for("admin.admin"))
    finally:
        conn.close()
    append_audit(u["id"], f"delete_user:{uid}", f"user:{uid}")
    flash("User deleted.", "success")
    return redirect(url_for("admin.admin"))
