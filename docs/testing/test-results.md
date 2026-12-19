# WebQila Test Results & Known Limitations

## Automated Verification Summary

| Check | Command / Scope | Status |
|---|---|---|
| TypeScript type check | `npx tsc --noEmit` (`lint_applet`) | **PASS** |
| Production frontend build | `npm run build` (`vite build` / `compile_applet`) | **PASS** |
| Python syntax check | `python3 -m py_compile` on `backend/`, `scanners/`, `benchmarks/`, `scripts/` | **PASS** |
| ORM-vs-MySQL DDL parity & ERD build | `python3 scripts/generate_actual_erd.py` (14 tables, 139 cols, 24 FKs, 2 views) | **PASS** |
| Core scanner unit tests | `scanners/webqila/tests/test_webqila.py` (9 tests) | **PASS** |
| Advanced scanner, FP & adapter tests | `scanners/webqila/tests/test_advanced_scanner.py` (27 tests) | **PASS** |
| Backend security & RBAC unit tests | `backend/tests/test_security_and_rbac.py` (6 tests) | **PASS** |
| Phase 1 config/fix & benchmark scorer tests | `backend/tests/test_phase1_fixes.py` (6 tests) | **PASS** |
| SQLite actual-schema, FK & isolation tests | `backend/tests/test_database_schema_sqlite.py` (7 tests, `PRAGMA foreign_keys=ON`) | **PASS** |
| Total Python `unittest` suite | **55 tests** | **PASS (55/55)** |
| Fresh database cleanliness check | 0 demo rows across all 14 tables; `001_seed_data.sql` seeds 17 detectors only | **PASS** |

## NOT TESTED in This Build Environment

Because Python runtime packages (`fastapi`, `uvicorn`, `sqlalchemy`, `alembic`, `pydantic`, `pymysql`), MySQL HeatWave, OWASP ZAP, ProjectDiscovery Nuclei, and live vulnerable lab targets are not installed in this container, the following items **were not executed live** and must be verified on your local Windows machine or cloud host:

| Item | Status | Notes |
|---|---|---|
| `alembic -c backend/alembic.ini upgrade head` against SQLite | **NOT TESTED** | `alembic.ini` `fileConfig` logging parsing verified via `unittest` (`KeyError: 'qualname'` resolved). |
| Live FastAPI server startup & HTTP calls (`/health`, `/health/db`, `/scanner/engines`, `/scans`) | **NOT TESTED** | Requires `pip install -r backend/requirements.txt`. |
| Live `python -m backend.app.db.create_admin` execution | **NOT TESTED** | Password/email validation and CLI structure verified via `unittest`. |
| Live OCI MySQL HeatWave schema, procedures, and TLS connection | **NOT TESTED** | Requires provisioned MySQL HeatWave instance and `WEBQILA_DB_SSL_CA`. |
| Live OWASP ZAP daemon integration | **NOT TESTED** | Alert normalization and honest `UNAVAILABLE` handling verified via `unittest`. |
| Live ProjectDiscovery Nuclei CLI execution | **NOT TESTED** | JSONL normalization and honest `UNAVAILABLE` handling verified via `unittest`. |
| Comparative benchmark vs OWASP Juice Shop / WebGoat / crAPI | **NOT RUN** | See `docs/benchmarks/methodology-and-results.md`. |

## Known Limitations

- **No headless browser engine**: Native crawling parses HTML, forms, script references, and inline/bundle JS route strings via stdlib parsers/regex rather than executing JavaScript in Chromium/Playwright.
- **Non-destructive indicator focus**: Native detectors rely on safe passive/canary checks and parser error signatures; they do not execute blind time-based exploit fuzzing, multi-step credential stuffing, or destructive payload verification.
- **Single-process background execution**: FastAPI `BackgroundTasks` runs scans inside the API worker process; high-volume production deployments should move scan orchestration to a dedicated worker queue (e.g., Celery/RQ).
- **Starter template packages in `package.json`**: Unused template dependencies (such as `@google/genai`, `express`, `dotenv`) remain listed to avoid disturbing the hosting template; they are not imported anywhere in `src/`, `backend/`, or `scanners/`.
