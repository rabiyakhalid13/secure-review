# Secure-Review (v2)

A Flask/SQLite client-review portal. Freelancers create projects and upload
versions; assigned clients review and decide; administrators manage users and
inspect the audit log without access to draft content.

## Run locally

Use Python 3.12 (the tested version). From the repository root:

```sh
python -m venv .venv
# macOS/Linux: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Copy `.env.example` to `.env`. Generate **two separate** random secrets with
`python -c "import secrets; print(secrets.token_hex(32))"` (run twice). Put one
into `SECRET_KEY` and the other into `ENCRYPTION_KEY`. Never commit actual keys.

For a disposable classroom demonstration only, set `DEMO_MODE=true` in
`.env` with an empty v2 database. Seeded sample accounts use the classroom
password `pass123`: `rabiya` and `talha` (freelancers), `client1` and
`client2` (clients), and `admin` (administrator). Do not enable demo seeding or
reuse seeded accounts on a shared or publicly reachable installation.
The default is **off**. For an installation without demo data, register a
freelancer and client through the app; a trusted operator must provision
administrator accounts separately. Self-registration cannot create admins.

```sh
python app.py
```

**Email verification.** New accounts must click an emailed link before they can
sign in, and "Forgot password" emails a one-time reset link. With `SMTP_HOST`
empty (the demo default) the email is printed in the terminal running
`python app.py`: copy the link from there into the browser. To send real email,
fill the `SMTP_*` values in `.env` (Gmail needs an App Password). Seeded demo
accounts are already verified.

**Clients can request work.** A client opens *Requests → Request a service*,
picks a freelancer and describes the job; the freelancer accepts (a project is
created automatically) or declines.

**Fresh start / after pulling Talha's changes:** stop the app and delete
`secure_review.db`, `secure_review.db.audit-head.json` and the `uploads/`
folder once. The audit chain and approval signatures now use separate keyed
HMACs, so data written by the older v2 build will not verify.

Open http://127.0.0.1:5000. Create a project as its freelancer, assign the
client, create a file entry, then upload a version. Sign in as the assigned
client to download the version and record a review. The admin account can
verify the audit chain from its dashboard.

Use a fresh v2 database and upload directory for this demo. Do not point this
version at existing v1 data without backing up and planning a schema, password
and encrypted-file migration. Keep keys safe alongside backups; changing the
encryption key without migration makes existing blobs unreadable and invalidates
approval signatures.

## Tests and security design

```sh
python -m unittest discover -s tests -v
```

Tests use temporary databases, uploaded files and generated test keys, with
CSRF enabled. No real accounts or existing data are needed.

See [CIA & OWASP 2025 mapping](docs/CIA_OWASP_Mapping.md) and
[STRIDE threat analysis](docs/STRIDE_Threat_Analysis.md) for threats, controls,
test coverage and known limitations. The intentionally vulnerable `main`
branch is not part of this change. This is a coursework demonstration, not a
production security certification. For a real HTTPS deployment set
`COOKIE_SECURE=true`, use a production WSGI server, shared rate-limit storage,
and deploy the other follow-up controls in the report.
