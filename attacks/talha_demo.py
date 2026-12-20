#!/usr/bin/env python3
"""
talha_demo.py  ·  Talha
Before/after demo for ENCRYPTION, FILE TAMPERING and AUDIT-LOG TAMPERING.

It plays an attacker who got access to the server's disk / database (not the
website). Run it from the project folder, on v1 and then on v2:

    python attacks/talha_demo.py peek      # 1. read the newest stored upload
    python attacks/talha_demo.py tamper    # 2. secretly change the newest stored upload
    python attacks/talha_demo.py editlog   # 3. rewrite an audit-log entry
    python attacks/talha_demo.py dellog    # 4. delete the newest audit-log entries

What to show after each step:
  1. v1: the file's real content is printed.        v2: random-looking bytes (AES-256-GCM).
  2. v1: client downloads the altered file, no warning.
     v2: download refused — "could not be decrypted (corrupted or tampered)".
  3/4. v1: admin page shows the fake log, nothing flags it.
       v2: Admin -> "Verify chain" -> "Audit chain BROKEN".
Upload a small .txt file first so step 1 is easy to read.
"""
import os
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(ROOT, "secure_review.db")
UPLOADS = os.path.join(ROOT, "uploads")


def conn():
    if not os.path.exists(DB):
        sys.exit("No secure_review.db here. Start the app, upload a file, then run again.")
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def newest_blob():
    row = conn().execute("SELECT stored_name FROM file_versions ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        sys.exit("No uploaded file yet. Upload one in the app first.")
    return os.path.join(UPLOADS, row["stored_name"])


def peek():
    path = newest_blob()
    data = open(path, "rb").read()
    print(f"Attacker opens {os.path.basename(path)} straight from the disk:\n")
    print(data[:200])
    print("\n-> readable? then the file is NOT encrypted (v1).  "
          "Random bytes? AES-256-GCM is protecting it (v2).")


def tamper():
    path = newest_blob()
    data = bytearray(open(path, "rb").read())
    if data[:4] in (b"%PDF", b"\x89PNG") or all(32 <= b < 127 or b in (9, 10, 13) for b in data[:50]):
        data += b"\n[changed by attacker]"          # readable file: append text
    else:
        data[-1] ^= 0x01                            # encrypted blob: flip one bit
    open(path, "wb").write(bytes(data))
    print(f"Changed {os.path.basename(path)} on disk. Now download it as the client.")
    print("v1: altered file is served silently.  v2: download is refused (tamper detected).")


def editlog():
    c = conn()
    row = c.execute("SELECT id, action FROM audit_log ORDER BY id LIMIT 1 OFFSET 1").fetchone()
    if not row:
        sys.exit("Audit log needs at least 2 entries (log in a couple of times).")
    c.execute("UPDATE audit_log SET action = 'nothing happened' WHERE id = ?", (row["id"],))
    c.commit()
    print(f"Audit entry {row['id']} '{row['action']}' rewritten to 'nothing happened'.")
    print("Now open Admin -> Verify chain.")


def dellog():
    c = conn()
    ids = [r["id"] for r in c.execute("SELECT id FROM audit_log ORDER BY id DESC LIMIT 2")]
    c.executemany("DELETE FROM audit_log WHERE id = ?", [(i,) for i in ids])
    c.commit()
    print(f"Deleted the newest audit entries {ids} (covering our tracks).")
    print("Now open Admin -> Verify chain.  (Do not click anything else first: every click "
          "adds a new entry, which v2 also flags.)")


if __name__ == "__main__":
    actions = {"peek": peek, "tamper": tamper, "editlog": editlog, "dellog": dellog}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        sys.exit(__doc__)
    actions[sys.argv[1]]()
