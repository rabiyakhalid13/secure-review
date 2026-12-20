"""
audit.py  ·  Talha
Tamper-evident audit logging for Secure-Review (v2).

Two innovative mechanisms live here:

  Innovation A — Hash-chained audit log with Merkle anchors (Integrity / A08, A09)
    Every entry's entry_hash = HMAC-SHA256(AUDIT_KEY, prev_hash || user_id || action
    || target || time). The first entry's prev_hash is the GENESIS constant, so any
    change to a past entry breaks every subsequent hash.
    Because the hash is KEYED (the key is derived from .env and never stored in the
    database), someone who can only edit the database cannot simply recompute a
    "valid" chain after tampering — they would need the secret key.
    Every ANCHOR_EVERY entries a Merkle root of that block is recorded in
    audit_anchors, and a signed "head checkpoint" file (outside the database)
    remembers the newest entry, so deleting the latest rows is also detected.

  Innovation B — Content-bound approval HMAC (Integrity / A08)
    An approval's signature = HMAC(APPROVAL_KEY, version_id || file_sha256 ||
    status || client_id). The token is bound to the EXACT file bytes, so an approval
    cannot be lifted from one file version and replayed on another.
"""
import os
import json
from datetime import datetime

from dotenv import load_dotenv

import db as _db
from db import get_db
from crypto import derive_subkey, hmac_sign, hmac_verify, sha256_bytes

load_dotenv()

GENESIS = "0" * 64          # entry_hash of the imaginary entry before the first
ANCHOR_EVERY = 5            # record a Merkle anchor every N entries

# Separate keys per job (key separation, derived from ENCRYPTION_KEY with HKDF).
AUDIT_KEY = derive_subkey("audit-chain")
APPROVAL_KEY = derive_subkey("approval-hmac")


# ------------------------------------------------------------------ head checkpoint
def _head_path() -> str:
    """Signed checkpoint file kept NEXT TO (not inside) the database."""
    return _db.DB_PATH + ".audit-head.json"


def _head_mac(count: int, last_id: int, head_hash: str) -> str:
    return hmac_sign(AUDIT_KEY, f"head|{count}|{last_id}|{head_hash}")


def _write_head(count: int, last_id: int, head_hash: str) -> None:
    """Remember the newest entry. Deleting the latest rows no longer goes unnoticed."""
    data = {"count": count, "last_id": last_id, "head_hash": head_hash,
            "mac": _head_mac(count, last_id, head_hash)}
    tmp = _head_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, _head_path())          # atomic swap: never a half-written file


def _read_head():
    try:
        with open(_head_path(), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ Innovation A
def _entry_hash(prev_hash: str, user_id, action: str, target, time: str) -> str:
    """Compute an entry's hash from the previous hash + its own content."""
    payload = f"{prev_hash}|{user_id}|{action}|{target or ''}|{time}"
    # Keyed hash (HMAC): without AUDIT_KEY nobody can forge a matching hash.
    return hmac_sign(AUDIT_KEY, payload)


def _merkle_root(hashes):
    """Compute a Merkle root over a list of leaf hashes (pairwise hashing)."""
    if not hashes:
        return ""
    layer = list(hashes)
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            left = layer[i]
            right = layer[i + 1] if i + 1 < len(layer) else layer[i]
            nxt.append(sha256_bytes((left + right).encode("utf-8")))
        layer = nxt
    return layer[0]


def append_audit(user_id, action: str, target=None):
    """Append one tamper-evident entry to the audit log.

    `target` optionally binds the entry to the entity acted on (e.g. a project id
    or file name); it becomes part of the hash so the entry cannot be moved to a
    different entity without breaking the chain.
    """
    conn = get_db()
    # Lock the database for writing BEFORE reading the last hash, so two requests
    # at the same moment cannot both chain onto the same previous entry.
    conn.execute("BEGIN IMMEDIATE")
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    last = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS
    entry_hash = _entry_hash(prev_hash, user_id, action, target, now)

    cur = conn.execute(
        "INSERT INTO audit_log (user_id, action, time, target, prev_hash, entry_hash) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, action, now, target, prev_hash, entry_hash),
    )
    new_id = cur.lastrowid

    # Record a Merkle anchor at the end of each block.
    total = conn.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"]
    if total % ANCHOR_EVERY == 0:
        block = conn.execute(
            "SELECT entry_hash FROM audit_log WHERE id > ? ORDER BY id",
            (new_id - ANCHOR_EVERY,),
        ).fetchall()
        hashes = [r["entry_hash"] for r in block]
        root = _merkle_root(hashes)
        block_no = total // ANCHOR_EVERY
        conn.execute(
            "INSERT INTO audit_anchors (block_no, start_id, end_id, merkle_root) "
            "VALUES (?, ?, ?, ?)",
            (block_no, new_id - ANCHOR_EVERY + 1, new_id, root),
        )

    conn.commit()
    conn.close()
    _write_head(total, new_id, entry_hash)
    return entry_hash


def verify_audit() -> dict:
    """Verify the whole hash chain + Merkle anchors.

    Returns {"ok": bool, "entries": int, "anchors": int, "errors": [str, ...]}.
    """
    conn = get_db()
    entries = conn.execute(
        "SELECT id, user_id, action, target, time, prev_hash, entry_hash "
        "FROM audit_log ORDER BY id"
    ).fetchall()
    anchors = conn.execute(
        "SELECT block_no, start_id, end_id, merkle_root FROM audit_anchors ORDER BY block_no"
    ).fetchall()
    conn.close()

    errors = []
    prev = GENESIS
    chain_hashes = {}
    for e in entries:
        expected = _entry_hash(e["prev_hash"], e["user_id"], e["action"], e["target"], e["time"])
        if e["prev_hash"] != prev:
            errors.append(f"entry {e['id']}: broken chain (prev_hash mismatch)")
        if e["entry_hash"] != expected:
            errors.append(f"entry {e['id']}: hash mismatch (tampered content)")
        prev = e["entry_hash"]
        chain_hashes[e["id"]] = e["entry_hash"]

    for a in anchors:
        block_hashes = []
        for rid in range(a["start_id"], a["end_id"] + 1):
            if rid in chain_hashes:
                block_hashes.append(chain_hashes[rid])
        if not block_hashes:
            errors.append(f"anchor block {a['block_no']}: missing entries")
            continue
        if _merkle_root(block_hashes) != a["merkle_root"]:
            errors.append(f"anchor block {a['block_no']}: Merkle root mismatch")

    # Head checkpoint: catches deletion of the NEWEST entries (tail truncation),
    # which the chain alone cannot see because nothing comes after them.
    head = _read_head()
    if head is not None:
        if head.get("mac") != _head_mac(head.get("count", -1), head.get("last_id", -1),
                                        head.get("head_hash", "")):
            errors.append("head checkpoint: signature invalid (checkpoint file edited)")
        elif not entries:
            if head["count"] > 0:
                errors.append(f"head checkpoint: log is empty but {head['count']} entries were recorded")
        else:
            last = entries[-1]
            if last["id"] < head["last_id"] or len(entries) < head["count"]:
                errors.append(f"head checkpoint: newest entries deleted "
                              f"(expected {head['count']} entries up to id {head['last_id']}, "
                              f"found {len(entries)} up to id {last['id']})")
            elif last["id"] == head["last_id"] and last["entry_hash"] != head["head_hash"]:
                errors.append("head checkpoint: newest entry replaced")
    elif entries:
        errors.append("head checkpoint: missing (checkpoint file deleted)")

    return {
        "ok": len(errors) == 0,
        "entries": len(entries),
        "anchors": len(anchors),
        "errors": errors,
    }


def get_audit_log(limit: int = 200):
    """Return the most recent audit entries (newest first) for the admin view."""
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return rows


# ------------------------------------------------------------------ Innovation B
def issue_approval_token(version_id, file_sha256: str, status: str, client_id) -> str:
    """Create a content-bound HMAC approval token.

    Bound to the EXACT version id + file bytes (sha256) + status + client, so it
    cannot be replayed on another version or file.
    """
    message = f"{version_id}|{file_sha256}|{status}|{client_id}"
    return hmac_sign(APPROVAL_KEY, message)


def verify_approval_token(version_id, file_sha256: str, status: str, client_id, signature: str) -> bool:
    """Verify a stored approval signature against its bound content."""
    if not signature:
        return False
    message = f"{version_id}|{file_sha256}|{status}|{client_id}"
    return hmac_verify(APPROVAL_KEY, message, signature)
