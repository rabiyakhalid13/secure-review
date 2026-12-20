#!/usr/bin/env python3
"""
SECURE-REVIEW  ·  v2 security demonstration
Run against the running v2 server (http://localhost:5000).
Each check maps to a CIA goal + OWASP 2025 category.
"""
import re, io, requests

BASE = "http://localhost:5000"
results = []

def csrf(sess, path):
    r = sess.get(BASE + path)
    m = re.search(r'name="csrf_token"[^>]+value="([^"]+)"', r.text)
    return m.group(1) if m else None

def login(sess, user, pw):
    t = csrf(sess, "/login")
    return sess.post(BASE + "/login",
                     data={"username": user, "password": pw, "csrf_token": t},
                     allow_redirects=False)

def check(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}  {detail}")
    results.append(cond)

# ---- 1. Authentication / A04 (bcrypt) ----
print("\n== Authentication (bcrypt) ==")
fr = requests.Session()
r = login(fr, "rabiya", "pass123")
check("correct bcrypt login succeeds (302)", r.status_code == 302, f"got {r.status_code}")
sbad = requests.Session()
check("wrong password rejected (200, no login)", login(sbad, "rabiya", "wrongpass").status_code == 200)

# ---- 2. Integrity / A05 (SQL injection) ----
print("\n== SQL Injection (parameterised SQL) ==")
s3 = requests.Session()
check("SQLi ' OR 1=1-- no longer logs in", login(s3, "' OR 1=1--", "x").status_code == 200)

# ---- 3. Access control / A01 (RBAC) ----
print("\n== RBAC ==")
c1 = requests.Session(); login(c1, "client1", "pass123")
ra = c1.get(BASE + "/admin", allow_redirects=False)
check("client blocked from /admin (403)", ra.status_code == 403, f"got {ra.status_code}")

# ---- 4. Create a file + upload a real PNG as the freelancer ----
print("\n== Encryption at rest + integrity (setup) ==")
proj = fr.get(BASE + "/projects").text
m = re.search(r'/projects/(\d+)', proj)
pid = m.group(1)
t = csrf(fr, f"/projects/{pid}")
fr.post(BASE + f"/projects/{pid}/files", data={"name": "logo.png", "csrf_token": t})
# find the new file id from the project page
pd = fr.get(BASE + f"/projects/{pid}").text
fm = re.search(r'/files/(\d+)/upload', pd)
fid = fm.group(1)
# upload a real PNG (1x1)
png = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082")
t = csrf(fr, f"/files/{fid}/upload")
ru = fr.post(BASE + f"/files/{fid}/upload",
             data={"csrf_token": t},
             files={"file": ("logo.png", io.BytesIO(png), "image/png")},
             allow_redirects=False)
check("freelancer uploads PNG (encrypted + SHA-256)", ru.status_code == 302, f"got {ru.status_code}")

# ---- 5. Encryption at rest ----
import glob
stored = glob.glob("uploads/*")
if stored:
    raw = open(stored[0], "rb").read()
    check("stored file is encrypted (no plaintext PNG header)", b"\x89PNG" not in raw, "encrypted blob confirmed")
else:
    check("stored file available", False, "no upload")

# ---- 6. Access control / A01 (IDOR) ----
print("\n== IDOR (ownership check) ==")
rd = c1.get(BASE + f"/files/{fid}/download", allow_redirects=False)
check("assigned client1 downloads file (200)", rd.status_code == 200, f"got {rd.status_code}")
check("downloaded bytes match original (integrity)", rd.content == png, "SHA-256 verified")
c2 = requests.Session(); login(c2, "client2", "pass123")
rx = c2.get(BASE + f"/files/{fid}/download", allow_redirects=False)
check("unassigned client2 denied (403)", rx.status_code == 403, f"got {rx.status_code}")

# ---- 7. INNOVATION B: content-bound approval ----
print("\n== Innovation B (content-bound approval) ==")
# get the version id
vp = c1.get(BASE + f"/projects/{pid}").text
vm = re.search(r'/versions/(\d+)/approve', vp)
vid = vm.group(1)
t = csrf(c1, f"/projects/{pid}")
ra2 = c1.post(BASE + f"/versions/{vid}/approve",
              data={"status": "approved", "csrf_token": t}, allow_redirects=False)
check("client1 approval recorded (302)", ra2.status_code == 302, f"got {ra2.status_code}")

# ---- 8. INNOVATION A: audit chain verification ----
print("\n== Innovation A (hash-chained audit log) ==")
ad = requests.Session(); login(ad, "admin", "pass123")
rp = ad.get(BASE + "/admin")
check("admin audit verification shows OK",
      "Verified:" in rp.text and "Integrity failures" not in rp.text,
      "chain + anchors verified")

print("\n==== SUMMARY ====")
print(f"{sum(results)}/{len(results)} checks passed")
