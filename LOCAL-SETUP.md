# WebQila — Local Windows 10/11 Development Guide

Follow these steps to download, configure, run, and test **WebQila** locally on Windows 10/11 using **PowerShell**, **VS Code**, **Git**, **Python 3.11+**, and **Node.js 20+**.

---

## 1. Prerequisites

Install on Windows:
- **Python 3.11+** (check *"Add python.exe to PATH"* during setup)
- **Node.js 20+ LTS** (includes `npm`)
- **Git for Windows**
- **VS Code** (recommended extensions: Python, Pylance, ESLint, Tailwind CSS IntelliSense)
- *(Optional)* **MySQL 8.0/8.4** or **Docker Desktop** if you want to test against MySQL locally instead of SQLite.

Verify installations in PowerShell:
```powershell
python --version
node --version
npm --version
git --version
```

---

## 2. Clone & Configure Environment

```powershell
git clone <YOUR_REPO_URL> webqila
cd webqila
Copy-Item .env.example .env
```

Generate a secure random JWT secret in PowerShell:
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Edit `.env` and set:
```env
WEBQILA_ENV=development
WEBQILA_DATABASE_URL=sqlite:///./webqila_dev.db
WEBQILA_JWT_SECRET_KEY=<PASTE_GENERATED_HEX_SECRET>
WEBQILA_CORS_ORIGINS=http://localhost:3000
WEBQILA_ALLOW_PRIVATE_LAB_TARGETS=false
VITE_WEBQILA_API_BASE_URL=http://localhost:8000/api/v1
```

> **Note:** SQLite is allowed **only** when `WEBQILA_ENV=development`. Production (`WEBQILA_ENV=production`) explicitly rejects SQLite and requires **OCI MySQL HeatWave** with TLS (`WEBQILA_DB_SSL_CA`). Temporary deprecated fallback support remains for legacy `WEBSENTRY_*` variables during migration.

---

## 3. Backend Setup & Database Migrations

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
```

### Option A: Local SQLite (Quickest)
```powershell
alembic -c backend/alembic.ini upgrade head
python -m backend.app.db.bootstrap
```
*(Inserts only the 5 RBAC role definitions, 17 detector definitions, and 7 default system settings — zero demo users, targets, scans, or vulnerabilities.)*

Create your first platform administrator securely via the CLI bootstrap utility (password prompted interactively, never passed in CLI args):
```powershell
python -m backend.app.db.create_admin --email admin@example.com --name "Platform Admin"
```

For separate cloud environment templates, see `backend/.env.example` (OCI Compute backend) and `.env.frontend.example` (AWS EC2 frontend).

### Option B: Local MySQL 8.0/8.4 (Matches OCI MySQL HeatWave)
```powershell
mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS webqila CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"
mysql -u root -p webqila < database/schema/001_webqila_mysql_heatwave.sql
mysql -u root -p webqila < database/procedures/001_procedures.sql
mysql -u root -p webqila < database/seed/001_seed_data.sql
```
Then set in `.env`:
```env
WEBQILA_DATABASE_URL=mysql+pymysql://webqila_app:<PASSWORD>@127.0.0.1:3306/webqila?charset=utf8mb4
```

Start the FastAPI backend:
```powershell
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify backend health:
- Open `http://127.0.0.1:8000/api/v1/health`
- Open `http://127.0.0.1:8000/api/v1/health/db`
- Open Swagger docs: `http://127.0.0.1:8000/api/docs`

---

## 4. Frontend Setup & Start

Open a **second** PowerShell terminal in the project root:
```powershell
npm install
npm run dev
```

Open:
- **User Dashboard:** `http://localhost:3000/`
- **Admin Panel Sign-In:** `http://localhost:3000/admin`

In **Profile and Settings** (or on `/admin`), confirm **FastAPI Base URL** is `http://127.0.0.1:8000/api/v1` (or `http://localhost:8000/api/v1`).

> **Note:** New self-registered users always receive the least-privilege `VIEWER` role. To promote an existing account or create the first platform admin, use `python -m backend.app.db.create_admin --email you@example.com --name "Your Name"` (add `--promote` if the email already exists).
>
> **Optional External Engines:** OWASP ZAP (`WEBQILA_ZAP_API_URL`, optional `WEBQILA_ZAP_API_KEY`) and ProjectDiscovery Nuclei (`nuclei` on `PATH`) are strictly optional and not bundled. WebQila reports their real status (`AVAILABLE` / `UNAVAILABLE`) via `GET /api/v1/scanner/engines`.

---

## 5. Isolated Local Lab Testing (e.g., OWASP Juice Shop)

Never scan systems you do not own or have explicit written authorization to test. For safe local testing against an isolated container such as OWASP Juice Shop:

1. Start your lab app on localhost (e.g. `http://127.0.0.1:3001`).
2. Set `WEBQILA_ALLOW_PRIVATE_LAB_TARGETS=true` in your **local** `.env` (keep `WEBQILA_ENV=development`).
3. Create a target with `allow_private_ip=true`, explicitly set status to `AUTHORIZED`, and run WebQila non-destructive checks.
4. Set `WEBQILA_ALLOW_PRIVATE_LAB_TARGETS=false` again before production deployment (production blocks private targets automatically).

---

## 6. Run Automated Tests

```powershell
# Frontend type-check & production build
npx tsc --noEmit
npm run build

# Python syntax & unit tests
python -m compileall backend scanners benchmarks scripts
$env:PYTHONPATH="."; python -m unittest scanners/webqila/tests/test_webqila.py scanners/webqila/tests/test_advanced_scanner.py backend/tests/test_security_and_rbac.py backend/tests/test_phase1_fixes.py backend/tests/test_database_schema_sqlite.py -v
```

---

## 7. Troubleshooting

- **PowerShell blocks `Activate.ps1`:** Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once in PowerShell.
- **CORS error calling FastAPI:** Ensure `WEBQILA_CORS_ORIGINS` in `.env` exactly matches `http://localhost:3000` (no trailing slash).
- **Port 3000 or 8000 already in use:** Stop the existing process or pass `--port 8001` to `uvicorn` and update `VITE_WEBQILA_API_BASE_URL`.
- **SQLite file accidentally tracked?** `.gitignore` already excludes `*.db`, `*.sqlite*`, `.env`, and `.venv/`. Always verify with `git status` before committing.
- **No users in a fresh database:** This is intentional (zero demo accounts). Run `python -m backend.app.db.create_admin` for your first admin or register a standard Viewer account via the UI.
