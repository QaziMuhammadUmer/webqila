# WebQila Deployment Map

| Component | Target Host | Runtime / Tech | Exposed Ports | Repo Paths |
|---|---|---|---|---|
| **Web Frontend (SPA)** | AWS EC2 (Amazon Linux 2023, 2 GB RAM, 16 GB disk) | Nginx serving static React + Vite + TypeScript `dist/` | `80` (redirect), `443` (HTTPS) | `src/`, `public/assets/webqila/`, `index.html`, `package.json`, `vite.config.ts`, `deployment/aws-frontend/` |
| **API & Orchestration** | OCI Compute (Ampere A1, 2 OCPU, 12 GB RAM) | Python 3.11+, FastAPI, SQLAlchemy 2.x, Alembic, Uvicorn | `443` via proxy (`127.0.0.1:8000` internal) | `backend/`, `deployment/oci-backend/` |
| **WebQila Scanner** | OCI Compute (same VM) | Python crawler, safe HTTP runner, SSRF/redirect guards, 17 detectors | Internal background task | `scanners/webqila/` |
| **Relational Database** | OCI MySQL HeatWave (Private VCN, managed) | MySQL 8.0.16+ / 8.4 (`InnoDB`, `utf8mb4_0900_ai_ci`), TLS required | `3306` **private VCN only** | `database/schema/`, `database/migrations/`, `database/procedures/`, `database/seed/`, `database/queries/` |
| **Documentation & ERD** | Repository | Actual PDF/PNG/draw.io ERDs, Mermaid ERDs, setup & cloud guides | N/A | `docs/`, `LOCAL-SETUP.md`, `README.md` |

## Boundary Rules
- **AWS EC2 hosts the static frontend build only** — no Python, no scanner execution, no database, and no backend secrets.
- **OCI Compute runs FastAPI + WebQila scanner** behind Nginx TLS with a hardened `systemd` unit (`webqila-api.service`).
- **OCI MySQL HeatWave never exposes port `3306` publicly** and requires TLS (`WEBQILA_DB_SSL_CA`) + least-privilege credentials (`webqila_app`).
- **Local Development:** Windows/Linux/macOS developers can run with `sqlite:///./webqila_dev.db` or local MySQL `webqila` (`WEBQILA_ENV=development`). Production (`WEBQILA_ENV=production`) explicitly prohibits SQLite.
- **Live Data Architecture:** UI starts cleanly without demo records until authenticated against a live FastAPI backend via `VITE_WEBQILA_API_BASE_URL` or Profile and Settings / `/admin`.
