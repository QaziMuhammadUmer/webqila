<p align="center">
  <img src="public/assets/webqila/webqila-logo-dark.png" alt="WebQila Logo" width="112" height="112" />
</p>

<h1 align="center">WebQila</h1>

<p align="center">
  <strong>Web Application Security Assessment Platform</strong><br />
  <em>Your Website. Your Fortress. Your Protection.</em>
</p>

---

**WebQila** (*Qila* / **قلعہ** — meaning *fortress* in Urdu) is a Pakistani-origin, enterprise-grade web application security assessment platform engineered for **authorized** testing, evidence-backed vulnerability tracking, remediation workflows, and strict server-side role-based access control (RBAC).

## Core Capabilities

- **Native Detection Engine (`scanners/webqila/`):** 17 modular security detectors covering SQL Injection, Reflected & Stored XSS, Authentication Weaknesses, Broken Access Control & IDOR, CSRF, Security Headers & Cookies, CORS, Path Traversal, File Upload Security, Information Disclosure, and API misconfigurations.
- **Safe Crawling & Scope Enforcement (`scope.py`, `crawler.py`, `runner.py`):** Explicit target authorization gates, DNS/IP resolution validation, SSRF and cloud metadata blocking, redirect destination validation, per-target rate limiting, timeouts, and header/body secret redaction.
- **Optional External Adapters (`scanners/webqila/adapters/`):** Plug-in support for OWASP ZAP (`WEBQILA_ZAP_API_URL`) and ProjectDiscovery Nuclei (`nuclei` on `PATH`), reporting live availability (`AVAILABLE` / `UNAVAILABLE`).
- **Role-Based Access Control (RBAC):** Strict server-side isolation between standard users and platform administrators. Separate `/admin` console covers 9 management sections protected by `require_admin` (`403 Forbidden` + audit event on denied access).
- **Dynamic Analytical Reporting:** 10 parameterized SQL reports executed live against the database with spreadsheet-safe CSV export and printable/PDF WebQila reports.
- **Dual Database Support:** Local SQLite (`sqlite:///./webqila_dev.db`) for zero-friction development; OCI MySQL HeatWave with TLS enforced in production (SQLite is strictly rejected when `WEBQILA_ENV=production`).

## Architecture

```text
React + TypeScript + Vite SPA (AWS EC2 / Nginx)
        │  HTTPS + Bearer JWT (in-memory only)
        ▼
FastAPI Backend + WebQila Scanner (OCI Compute / systemd)
        │  SQLAlchemy 2.x + TLS (private VCN subnet)
        ▼
OCI MySQL HeatWave (14 normalized tables, 24 foreign keys, 2 views)
```

## Quick Start (Local Development)

### 1. Environment Configuration
```bash
git clone <YOUR_REPO_URL> webqila
cd webqila
cp .env.example .env
```
On Windows PowerShell: `Copy-Item .env.example .env`

Generate a random JWT secret:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Key environment variables (all use the `WEBQILA_` prefix; deprecated `WEBSENTRY_` variables are temporarily accepted as fallbacks with a deprecation warning during migration):

| Variable | Development Example | Notes |
|---|---|---|
| `WEBQILA_ENV` | `development` | Set `production` on OCI Compute |
| `WEBQILA_DATABASE_URL` | `sqlite:///./webqila_dev.db` | Production requires `mysql+pymysql://...` (MySQL HeatWave) |
| `WEBQILA_JWT_SECRET_KEY` | `<64-char hex secret>` | Never commit real secrets |
| `WEBQILA_CORS_ORIGINS` | `http://localhost:3000` | Must match frontend origin |
| `WEBQILA_ALLOW_PRIVATE_LAB_TARGETS` | `false` | Blocked automatically in production |
| `WEBQILA_DB_SSL_CA` | *(empty in dev)* | Required path to CA cert in production |
| `VITE_WEBQILA_API_BASE_URL` | `http://localhost:8000/api/v1` | Frontend API target |

Separate templates are provided in `backend/.env.example` (OCI Compute backend) and `.env.frontend.example` (AWS EC2 frontend).

### 2. Backend Setup & Database Initialization
```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt

alembic -c backend/alembic.ini upgrade head
python -m backend.app.db.bootstrap
python -m backend.app.db.create_admin --email admin@example.com --name "Platform Admin"
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify endpoints:
- Health: `http://127.0.0.1:8000/api/v1/health`
- DB Health: `http://127.0.0.1:8000/api/v1/health/db`
- OpenAPI Docs: `http://127.0.0.1:8000/api/docs`

### 3. Frontend Setup
```bash
npm install
npm run dev
```

- User Dashboard: `http://localhost:3000/`
- Admin Panel: `http://localhost:3000/admin`

## Automated Testing

```bash
# TypeScript check & production build
npx tsc --noEmit
npm run build

# Python syntax & unit tests
python -m compileall backend scanners benchmarks scripts
PYTHONPATH=. python -m unittest \
  scanners/webqila/tests/test_webqila.py \
  scanners/webqila/tests/test_advanced_scanner.py \
  backend/tests/test_security_and_rbac.py \
  backend/tests/test_phase1_fixes.py \
  backend/tests/test_database_schema_sqlite.py -v
```

## Database & Actual ERD

The production schema defines **14 tables, 139 columns, 24 foreign keys, and 2 SQL views** (`v_scan_summary`, `v_vulnerability_summary`) with no stored `reports` table. Cross-validated parity assets are generated directly from the ORM and MySQL DDL via `python3 scripts/generate_actual_erd.py`:

- [`docs/database/WebQila-Actual-ERD.pdf`](docs/database/WebQila-Actual-ERD.pdf)
- [`docs/database/WebQila-Actual-ERD.png`](docs/database/WebQila-Actual-ERD.png)
- [`docs/database/WebQila-Actual-ERD.drawio`](docs/database/WebQila-Actual-ERD.drawio)
- [`docs/diagrams/webqila-erd.mmd`](docs/diagrams/webqila-erd.mmd)

## Deployment & Operations

- **Windows 10/11 Local Setup:** [`LOCAL-SETUP.md`](LOCAL-SETUP.md)
- **Deployment Architecture Map:** [`DEPLOYMENT-MAP.md`](DEPLOYMENT-MAP.md)
- **AWS EC2 Frontend Deployment:** [`deployment/aws-frontend/DEPLOY.md`](deployment/aws-frontend/DEPLOY.md)
- **OCI Compute & MySQL HeatWave:** [`deployment/oci-backend/DEPLOY.md`](deployment/oci-backend/DEPLOY.md)
- **Database Guide:** [`database/README.md`](database/README.md)

## Migration Compatibility Note

To preserve safe upgrades for existing databases deployed before the WebQila rebrand:
- Alembic revision filenames `backend/alembic/versions/0001_websentry_initial.py` and `0002_sync_constraints_and_indexes.py` are intentionally preserved.
- Temporary deprecated fallbacks accept `WEBSENTRY_*` backend env vars, `VITE_WEBSENTRY_API_BASE_URL` on the frontend, and the legacy `websentry-admin` organization slug inside `create_admin.py`.

## Responsible Use & Authorization Notice

WebQila is designed strictly for **authorized** security assessments of applications you own or have explicit written permission to test. Unauthorized scanning against third-party systems is prohibited and may be illegal.
