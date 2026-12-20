"""
service_requests.py  ·  Talha
Client service requests for Secure-Review (v2).

Before this, only a freelancer could start a project; a client had no way to
ask for work. Now:
  - a CLIENT sends a request (title + details) to a chosen freelancer
  - the FREELANCER sees incoming requests and can Accept or Decline
  - Accept creates the project automatically (freelancer + that client)
  - the client can cancel a request while it is still pending

Security in this file (same rules as the rest of v2):
  - role checks: only clients create/cancel, only freelancers accept/decline
  - ownership checks in the SQL itself ("... AND freelancer_id = ?"), so a user
    who changes the request id in the URL gets 404 (no IDOR, no info leak)
  - status can only move from 'pending' (no double accept / race)
  - parameterized SQL, CSRF tokens on every form, length limits on input
  - every action is written to the tamper-evident audit log
"""
from flask import Blueprint, render_template, request, redirect, url_for, flash, abort

from db import get_db
from audit import append_audit
from auth import current_user

requests_bp = Blueprint("service_requests", __name__)

MAX_TITLE = 120
MAX_DETAILS = 2000


def _login_required():
    u = current_user()
    if not u:
        abort(401)
    return u


@requests_bp.app_errorhandler(401)
def _unauthorized(e):
    return redirect(url_for("auth.login"))


@requests_bp.route("/requests")
def list_requests():
    u = _login_required()
    conn = get_db()
    if u["role"] == "client":
        rows = conn.execute(
            "SELECT r.*, f.username AS other FROM service_requests r "
            "JOIN users f ON f.id = r.freelancer_id WHERE r.client_id = ? ORDER BY r.id DESC",
            (u["id"],),
        ).fetchall()
    elif u["role"] == "freelancer":
        rows = conn.execute(
            "SELECT r.*, c.username AS other FROM service_requests r "
            "JOIN users c ON c.id = r.client_id WHERE r.freelancer_id = ? ORDER BY r.id DESC",
            (u["id"],),
        ).fetchall()
    else:
        conn.close()
        abort(403)   # admin oversees the audit log, not client business
    conn.close()
    return render_template("requests.html", user=u, reqs=rows)


@requests_bp.route("/requests/new", methods=["GET", "POST"])
def new_request():
    u = _login_required()
    if u["role"] != "client":
        abort(403)
    conn = get_db()
    freelancers = conn.execute(
        "SELECT id, username FROM users WHERE role = 'freelancer' AND email_verified = 1 "
        "ORDER BY username"
    ).fetchall()
    if request.method == "POST":
        fid = request.form.get("freelancer_id", type=int)
        title = request.form.get("title", "").strip()
        details = request.form.get("details", "").strip()
        valid_ids = {f["id"] for f in freelancers}
        if (fid not in valid_ids or not title or not details
                or len(title) > MAX_TITLE or len(details) > MAX_DETAILS):
            conn.close()
            flash(f"Pick a freelancer, and add a title (max {MAX_TITLE}) and "
                  f"details (max {MAX_DETAILS} characters).", "error")
            return render_template("request_new.html", user=u, freelancers=freelancers), 400
        cur = conn.execute(
            "INSERT INTO service_requests (client_id, freelancer_id, title, details) "
            "VALUES (?, ?, ?, ?)",
            (u["id"], fid, title, details),
        )
        conn.commit()
        rid = cur.lastrowid
        conn.close()
        append_audit(u["id"], f"service_request:{rid}", f"request:{rid}")
        flash("Request sent. The freelancer will accept or decline it.", "success")
        return redirect(url_for("service_requests.list_requests"))
    conn.close()
    return render_template("request_new.html", user=u, freelancers=freelancers)


@requests_bp.route("/requests/<int:rid>/accept", methods=["POST"])
def accept_request(rid):
    u = _login_required()
    if u["role"] != "freelancer":
        abort(403)
    conn = get_db()
    # Ownership check inside the query: only the freelancer it was sent to.
    req = conn.execute(
        "SELECT * FROM service_requests WHERE id = ? AND freelancer_id = ?", (rid, u["id"])
    ).fetchone()
    if req is None:
        conn.close()
        abort(404)
    if req["status"] != "pending":
        conn.close()
        flash("This request was already handled.", "error")
        return redirect(url_for("service_requests.list_requests"))
    cur = conn.execute(
        "INSERT INTO projects (title, freelancer_id, client_id) VALUES (?, ?, ?)",
        (req["title"], u["id"], req["client_id"]),
    )
    pid = cur.lastrowid
    # "AND status = 'pending'" makes double-accept impossible even if two clicks race.
    changed = conn.execute(
        "UPDATE service_requests SET status = 'accepted', project_id = ? "
        "WHERE id = ? AND status = 'pending'", (pid, rid),
    ).rowcount
    if not changed:
        conn.rollback()
        conn.close()
        flash("This request was already handled.", "error")
        return redirect(url_for("service_requests.list_requests"))
    conn.commit()
    conn.close()
    append_audit(u["id"], f"accept_request:{rid}", f"project:{pid}")
    flash("Request accepted — a project was created for this client.", "success")
    return redirect(url_for("projects.project_detail", pid=pid))


def _set_status(rid, u, owner_col, new_status, action):
    # owner_col is never user input; the allow-list keeps the f-string safe.
    if owner_col not in ("freelancer_id", "client_id"):
        raise ValueError("bad column")
    conn = get_db()
    changed = conn.execute(
        f"UPDATE service_requests SET status = ? "
        f"WHERE id = ? AND {owner_col} = ? AND status = 'pending'",
        (new_status, rid, u["id"]),
    ).rowcount
    conn.commit()
    conn.close()
    if not changed:
        abort(404)   # not yours, not found, or no longer pending
    append_audit(u["id"], f"{action}:{rid}", f"request:{rid}")


@requests_bp.route("/requests/<int:rid>/decline", methods=["POST"])
def decline_request(rid):
    u = _login_required()
    if u["role"] != "freelancer":
        abort(403)
    _set_status(rid, u, "freelancer_id", "declined", "decline_request")
    flash("Request declined.", "success")
    return redirect(url_for("service_requests.list_requests"))


@requests_bp.route("/requests/<int:rid>/cancel", methods=["POST"])
def cancel_request(rid):
    u = _login_required()
    if u["role"] != "client":
        abort(403)
    _set_status(rid, u, "client_id", "cancelled", "cancel_request")
    flash("Request cancelled.", "success")
    return redirect(url_for("service_requests.list_requests"))
