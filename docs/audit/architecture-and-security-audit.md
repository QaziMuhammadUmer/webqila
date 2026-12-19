# WebFusion — Architecture & Security Audit Report

**Product:** WebFusion — *Unified Web Application Security & Intelligence Platform*  
**Scope:** Full repository audit across frontend, backend API, WebQila, DOMTrace, Unified Intelligence Engine, MySQL HeatWave database layer, security controls, test coverage, and deployment artifacts.  
**Audit Method:** Direct static inspection of source code and SQL DDL plus execution of sandboxed build, type-check, syntax, audit, and unit-test commands. No live MySQL server, Playwright browser, or live OWASP Juice Shop instance exists in this sandbox; those items are explicitly flagged rather than claimed as verified.

---

## Status Classification Key

- **Implemented and verified** — Real code exists and was verified in this sandbox by build, type-check, static DDL audit, or automated unit tests.
- **Implemented but not runtime-tested** — Real code exists and compiles cleanly, but requires external infrastructure (MySQL 8.0+/8.4 HeatWave, FastAPI runtime dependencies, live target, or cloud host) to test end-to-end.
- **Simulated using seed/demo data** — Rendered in the UI using local in-memory seed records while in **Demo Mode** (clearly labeled in the interface).
- **Not implemented** — Required for full production autonomy but not present as runnable code yet.

---

## 1. Executive Summary of the 10 Audit Areas

| # | Area | Status | Notes |
|---|---|---|---|
| 1 | Frontend Architecture & API Integration | **Implemented and verified** (build/lint) / **Simulated in Demo Mode** | React 19 + TypeScript + Vite SPA. Includes an explicit header toggle between **Demo Mode** (seed data) and **Live API** (`src/services/api.ts` calling `/api/v1/*` with in-memory Bearer token). Live mode has not been tested against a running backend + MySQL instance yet. |
| 2 | FastAPI Backend & REST Endpoints | **Implemented but not runtime-tested** | 25+ REST endpoints across health, auth, orgs, users, applications CRUD, targets/authorization, scans, findings/relationships, remediation, retests, audit logs, and 15 SQL reports (`backend/app/api/v1/router.py`). All Python files pass `py_compile`; live HTTP/DB tests require FastAPI/SQLAlchemy/MySQL runtime. |
| 3 | WebQila Scanner | **Implemented and verified** (analyzer & scope unit tests) / **Not implemented** (live crawler/worker) | 6 real detector classes + URL normalization, SSRF/IPv4-mapped IPv6/userinfo/redirect validation in `scanners/webqila/`. No live HTTP fetcher, crawler loop, or background queue worker is implemented yet. |
| 4 | DOMTrace Scanner | **Implemented and verified** (static analyzer unit tests) / **Not implemented** (headless browser runner) | Static JS source/sink analyzer, `postMessage` origin check, storage/token pattern checks, API reference extraction, and compound SemVer advisory matching in `scanners/domtrace/analyzer.py`. No Playwright headless DOM runner is implemented yet. |
| 5 | Unified Intelligence Engine | **Implemented and verified** (unit tests) | Canonical URL fingerprinting, deduplication preserving occurrences, path-boundary cross-layer JS↔API correlation, and retest lifecycle state evaluation in `intelligence/pipeline.py`. |
| 6 | Database Schema (27 Tables & Relationships) | **Implemented and verified** (static DDL inspection) / **Not runtime-tested** | All 27 tables, 62 FKs, 82 CHECKs, unique constraints, indexes, and 3NF structure verified directly in `database/schema/001_webfusion_mysql_heatwave.sql`. Not yet executed on a live MySQL HeatWave server. |
| 7 | SQL Migrations, Views, Triggers, Procedures & Reports | **Implemented and verified** (static compatibility) / **Not runtime-tested** | 2 `SIGNAL SQLSTATE '45000'` triggers (avoiding MySQL Error 3823), 3 views, 2 procedures, 15 parameterized reports, 0 Oracle PL/SQL leaks. `sp_record_retest_and_update_finding` fixed to verify task ownership and reopen tasks on `STILL_VULNERABLE`. |
| 8 | Authentication, Authorization & RBAC | **Implemented and verified** (crypto/JWT/rate-limit unit tests) / **Not runtime-tested** (HTTP routes) | `scrypt` password hashing, strict HS256 JWT verification, production secret enforcement, in-memory sliding-window rate limiting, server-side org-membership permission checks (`_require_org_permission`, `_accessible_org_ids`), and least-privilege `VIEWER` self-registration. |
| 9 | Target Authorization, SSRF Protection & Scanner Safety | **Implemented and verified** (unit tests) | Explicit org target authorization + expiry checks before scan creation, URL userinfo blocking, IPv4-mapped IPv6 unwrapping (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`), cloud metadata host blocking, per-hop redirect re-validation, and hard production kill-switch blocking `allow_private_ip=True`. |
| 10 | Test Coverage & Deployment Readiness | **Partially ready** | 16/16 Python unit tests, `py_compile` (16 files), `vite build`, `tsc --noEmit`, `bun audit` (0 vulns / 296 pkgs), and branding grep (0 hits) passed. Live MySQL execution, live HTTP integration tests, background scan workers, OWASP Juice Shop live runs, admin bootstrap CLI, multi-worker rate limiting (Nginx/Redis), and AWS/OCI TLS cutover remain. |

---

## 2. Product Identity Audit

All product-facing UI components, metadata, seed labels, backend descriptions, SQL comments, and AWS deployment configs were audited and cleaned of academic/course labels (`CY4511`, `Database Systems Lab`, `CCP Project`, `CCP Dashboard`, `CCP SQL Reports`, `Course Project`, `Lab Project`, `CUST`, and standalone `CCP`).

- **Updated:** `/index.html`, `/metadata.json`, `/README.md`, `/database/README.md`, `/database/queries/02_reports_15.sql`, `/database/queries/03_joins_subqueries_transactions_explain.sql`, `/database/seed/001_seed_data.sql`, `/deployment/aws-frontend/nginx.conf`, `/deployment/aws-frontend/DEPLOY.md`, `/src/data/seedStore.ts`, `/src/components/DatabaseLabView.tsx`, `/src/components/ReportsView.tsx`, `/src/App.tsx`, `/backend/app/main.py`.
- **Verification:** Recursive grep across `src/`, `index.html`, `metadata.json`, `backend/`, `scanners/`, `intelligence/`, `database/`, and `deployment/` returned **0 hits**.
- **Preserved untouched:** Separate academic traceability and viva documents under `docs/ccp-mapping/`, `docs/reports/`, `docs/viva/`, and `docs/database/platform-decision-mysql-heatwave.md`.
- **UI Note:** The former `CCP Matrix` tab in `DatabaseLabView.tsx` was replaced with `Security Controls`, reporting honest verification states (`Implemented`, `DDL verified`, `Unit tested`, `Live DB pending`, `Deployment ready`).

---

## 3. Frontend & Backend Integration Audit

### Backend Endpoint Inventory (`backend/app/api/v1/router.py`)
- **Health:** `GET /health`, `GET /health/db`
- **Auth:** `POST /auth/register` (rate-limited, least-privilege `VIEWER`), `POST /auth/login` (rate-limited, audit logged), `GET /auth/me`
- **Tenancy & Users:** `GET /organizations`, `GET /users` (org-scoped)
- **Applications:** `GET /applications`, `POST /applications`, `PATCH /applications/{application_id}`, `DELETE /applications/{application_id}`
- **Targets:** `GET /targets`, `POST /targets`, `PATCH /targets/{target_id}/authorization`
- **Scans:** `GET /scans`, `POST /scans` (rate-limited, checks org permission, target `AUTHORIZED` status, expiry, and target policy)
- **Findings & Intelligence:** `GET /findings`, `GET /findings/relationships`, `PATCH /findings/{finding_id}/status`
- **Remediation & Retests:** `GET /remediation`, `POST /remediation`, `GET /retests`, `POST /retests` (checks task ownership & app match before invoking `sp_record_retest_and_update_finding`)
- **Audit & Reports:** `GET /audit-logs`, `GET /reports/{report_key}` (all 15 SQL reports org-scoped via parameterized `expanding=True` `IN :org_ids`)

### Frontend Integration (`src/App.tsx`, `src/services/api.ts`, `src/components/ReportsView.tsx`)
- **Demo Mode (default when unauthenticated or toggled):** Clearly displays an amber **Demo Mode** indicator and serves the in-memory dataset from `src/data/seedStore.ts`.
- **Live API Mode:** Uses `VITE_WEBFUSION_API_BASE_URL` with an **in-memory-only** Bearer JWT (`setAuthToken`/`getAuthToken` — never persisted in `localStorage` or `sessionStorage`). Includes inline Sign In / Register in Settings & Auth, live data refresh, live CRUD/workflow actions, and live execution of all 15 SQL reports with real error surfacing.
- **Unverified Gap:** End-to-end Live API calls have **not** been executed against a live FastAPI + MySQL HeatWave server in this sandbox.

---

## 4. Scanner Audit & Verification Matrix

### WebQila (`scanners/webqila/`)
- **Genuinely implemented modules:**
  - `scope.py`: `normalize_url()`, `endpoint_hash()`, `is_ip_blocked()`, `ScopePolicy` (`is_in_scope()`, `is_redirect_allowed()`, `production_mode` hard kill-switch).
  - `detectors.py`: `SecurityHeadersDetector`, `CookieSecurityDetector` (now reads multiple `Set-Cookie` headers via `cookie_headers`), `CorsMisconfigDetector`, `SafeSqlErrorDetector`, `ReflectedXssCanaryDetector`, `CsrfIndicatorDetector`.
- **Not implemented / placeholders:**
  - No live HTTP crawler/requester or async worker dispatching requests and handling throttling/backoff/retries.
  - Active checks currently inspect supplied `HttpResponseSample` objects rather than issuing live probes over `httpx`/`aiohttp`.

### DOMTrace (`scanners/domtrace/`)
- **Genuinely implemented modules:**
  - `analyzer.py`: Regex/lexical static JS analyzer covering DOM `SOURCES` (`document.URL`, `document.referrer`, `document.cookie`, `window.name`, etc.) and `SINKS`, `postMessage` listeners missing origin checks (comment-stripped), insecure web storage patterns, JS API endpoint reference extraction (`JsApiReference`), and compound SemVer advisory matching (`_matches_version_range()`).
- **Not implemented / placeholders:**
  - No Playwright/headless Chromium driver to execute SPAs, capture runtime DOM sinks, or download remote JS bundles automatically.
  - Taint tracking is lexical-window based, not full AST data-flow analysis.

### Scanner Test Matrix

*Note: No live OWASP Juice Shop instance was reachable or executed in this sandbox. Synthetic unit tests are clearly distinguished from unexecuted live runs.*

| Vulnerability Category | Scanner Module | Test Application & Scenario | Expected Result | Actual Result | False-Positive Observations |
|---|---|---|---|---|---|
| Missing security headers | `WebQila / SecurityHeadersDetector` | Synthetic unit test (`test_webqila.py`) — sample missing CSP/HSTS/X-Content-Type-Options | Flag missing header findings | **Verified (Pass)** — unit test matched expected findings | Internal JSON-only API responses may not need CSP frame-ancestors in the same way as HTML pages; tune severity by `Content-Type`. |
| Insecure session cookies (`HttpOnly`, `Secure`, `SameSite`) | `WebQila / CookieSecurityDetector` | Synthetic unit test (`test_security_and_rbac.py`) — multiple `Set-Cookie` headers in `cookie_headers` | Flag every insecure cookie without overwriting earlier headers | **Verified (Pass)** — fixed dict collapse & verified multiple cookies flagged | Non-session preference cookies (e.g., theme/locale) may trigger noise unless filtered by cookie name/entropy. |
| Permissive CORS | `WebQila / CorsMisconfigDetector` | Synthetic unit test (`test_webqila.py`) — reflected origin / wildcard with credentials | Flag CORS misconfiguration | **Verified (Pass)** | Public read-only CDN/API assets using `*` without credentials are intentionally permissive; require credentialed check for High severity. |
| SQL error disclosure | `WebQila / SafeSqlErrorDetector` | Synthetic unit test (`test_webqila.py`) — benign error response containing SQL syntax signature | Flag passive SQL error leak | **Verified (Pass)** | Documentation pages or blog posts quoting SQL error strings can produce false positives. |
| Reflected XSS canary | `WebQila / ReflectedXssCanaryDetector` | Synthetic unit test (`test_webqila.py`) — safe canary reflected unescaped in HTML | Flag reflection candidate | **Verified (Pass)** | JSON responses echoing user input safely should not be treated as executable HTML XSS without checking `Content-Type`. |
| Missing CSRF token indicator | `WebQila / CsrfIndicatorDetector` | Synthetic unit test (`test_webqila.py`) — state-changing HTML form lacking hidden token | Flag CSRF review candidate | **Verified (Pass)** | **High FP risk on SPAs:** Token-based Authorization header APIs and custom-header AJAX forms legitimately omit hidden CSRF inputs (documented in detector description). |
| Scope, metadata, IPv4-mapped IPv6 & redirect checks | `WebQila / ScopePolicy` | Synthetic unit tests (`test_webqila.py`, `test_security_and_rbac.py`) — `169.254.169.254`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `user:pass@host`, off-scope redirect | Block out-of-scope, metadata, private/loopback (when disabled), userinfo, and bad redirects | **Verified (Pass)** | DNS rebinding requires pinning the resolved IP at connection time inside the future HTTP worker. |
| DOM source-to-sink & storage | `DOMTrace / analyzer.py` | Synthetic unit test (`test_domtrace.py`) — JS snippet with `location.search` → `innerHTML` and token storage | Detect source-to-sink, storage, and API paths | **Verified (Pass)** | Lexical proximity heuristics can link unrelated source and sink statements in minified bundles; AST parsing is recommended for v2. |
| `postMessage` origin check bypass | `DOMTrace / analyzer.py` | Synthetic unit test (`test_security_and_rbac.py`) — listener containing `// origin` comment without real `event.origin` check | Still flag missing origin validation | **Verified (Pass)** | Valid checks delegated to a helper function (e.g., `isAllowedOrigin(evt)`) may appear as false positives. |
| Vulnerable JS dependency range | `DOMTrace / _matches_version_range` | Synthetic unit test (`test_security_and_rbac.py`) — compound SemVer range `>=1.2.0 <2.0.0` | Match versions inside range; reject outside | **Verified (Pass)** | Pre-release tags (`-alpha`, `-rc.1`) are not yet parsed in the numeric tuple comparator. |
| Live E2E OWASP Juice Shop scan | WebQila + DOMTrace + Intelligence | Authorized OWASP Juice Shop staging instance | End-to-end discovery, scan, correlation, DB persistence | **Not Executed** | Requires live Juice Shop target, HTTP worker/crawler, optional Playwright runner, and MySQL HeatWave instance. |

---

## 5. Database Verification Summary (MySQL HeatWave)

Static inspection confirmed **100% MySQL 8.0+/8.4 HeatWave compatibility** with **0 Oracle PL/SQL leaks** across all 7 SQL files (`VARCHAR2`, `NUMBER(`, `NVL(`, `SYSDATE`, `CLOB`, `ROWNUM`, `DUAL`, `DBMS_OUTPUT`).

- **All 27 Tables (`database/schema/001_webfusion_mysql_heatwave.sql`):**
  1. `organizations`
  2. `user_roles`
  3. `users`
  4. `organization_memberships`
  5. `applications`
  6. `authorized_targets`
  7. `scan_jobs`
  8. `scan_module_runs`
  9. `web_pages`
  10. `endpoints`
  11. `parameters`
  12. `js_assets`
  13. `js_asset_endpoints`
  14. `vulnerability_advisories`
  15. `dependencies`
  16. `dependency_advisories`
  17. `test_cases`
  18. `test_executions`
  19. `findings`
  20. `finding_occurrences`
  21. `finding_endpoints`
  22. `finding_js_assets`
  23. `finding_evidence`
  24. `finding_relationships`
  25. `remediation_tasks`
  26. `retest_results`
  27. `audit_logs`
  *(Plus migration tracking table `schema_migrations` in `database/migrations/0001_initial_schema.sql`.)*
- **Integrity Objects:** 62 foreign keys, 82 `CHECK` constraints, unique constraints & indexes across lookup/join/fingerprint keys, 2 triggers (`trg_finding_rel_no_self_bi`, `trg_finding_rel_no_self_bu`), 3 views (`v_finding_summary`, `v_scan_summary`, `v_org_security_posture`), and 2 stored procedures (`sp_record_retest_and_update_finding`, `sp_create_scan_job_with_modules`).
- **3NF Alignment:** Roles, memberships, targets, endpoints, parameters, JS assets, advisories, findings, evidence, relationships, remediation tasks, and retests are normalized into separate entities with surrogate/composite keys to avoid update anomalies and transitive dependencies.
- **Documented Schema/Procedure Change (No table DDL altered):**
  - `database/procedures/001_procedures.sql` (`sp_record_retest_and_update_finding`): added ownership validation verifying `p_remediation_task_id` belongs to `p_finding_id` (raises `SIGNAL SQLSTATE '45000'` otherwise), preserved active status on `STILL_VULNERABLE` unless prior status was `FIXED` or `PENDING_RETEST` (then transitions to `REOPENED`), and reopens linked `remediation_tasks` to `'OPEN'` with `completed_at = NULL`.
  - `backend/app/models/entities.py`: aligned 5 ORM unsigned integer columns 1:1 with the MySQL DDL (`port`, `max_requests_per_sec`, `http_status`, `crawl_depth`, `last_http_status`) and `AuditLog.entity_id`.
  - `database/seed/001_seed_data.sql`: replaced incompatible `$argon2id$` placeholders with explicit non-login `scrypt$DISABLED$PLACEHOLDER_SET_VIA_BOOTSTRAP_API` values.
- **Not Runtime-Tested:** Live MySQL HeatWave DDL execution, triggers, procedures, seed load, and `EXPLAIN` plans have not been run because `mysql` is not installed in this sandbox.

---

## 6. Bugs & Security Issues Discovered and Fixed

1. **Missing RBAC & org isolation in backend routes** → Added `_accessible_org_ids()` and `_require_org_permission()` across all endpoints and scoped all 15 SQL reports to authorized org IDs.
2. **Client-supplied `allow_private_ip=True` bypass** → Added `_validate_target_url_policy()` plus `ScopePolicy.production_mode` kill-switch so private IPs are blocked whenever `env=production` or `WEBFUSION_ALLOW_PRIVATE_LAB_TARGETS=false`.
3. **Weak JWT parsing & missing production secret check** → Added `validate_jwt_secret_for_env()`, strict `alg == "HS256"` check, length cap, and safe base64/JSON exception handling (`backend/app/core/security.py`, `backend/app/main.py`).
4. **Missing dependency for email validation** → Updated `backend/requirements.txt` from `pydantic` to `pydantic[email]`.
5. **Missing auth/scan rate limiting** → Added `backend/app/core/rate_limit.py` (`SlidingWindowRateLimiter`) applied to `/auth/login`, `/auth/register`, and `POST /scans`.
6. **Target URL smuggling & IPv6 bypasses** → Updated `scanners/webqila/scope.py` to block `user:pass@host`, unwrap IPv4-mapped IPv6 (`::ffff:...`), block `localhost` when private IPs are disabled, and re-validate every redirect hop via `is_redirect_allowed()`.
7. **Multiple `Set-Cookie` header collapse** → Added `cookie_headers: List[str]` in `scanners/webqila/detectors.py` so every cookie header is inspected independently.
8. **`postMessage` comment bypass & partial SemVer matcher** → Updated `scanners/domtrace/analyzer.py` to strip `//` comments, require real `event.origin` property references, expand `SOURCES`, and support compound SemVer ranges (`>=1.2.0 <2.0.0`).
9. **Cross-layer substring false positives & retest state bug** → Updated `intelligence/pipeline.py` to canonicalize fingerprint URLs, use path-boundary matching in `correlate_cross_layer()`, and preserve active finding statuses when `still_detected=True` (mirrored in `001_procedures.sql` and `src/App.tsx`).
10. **Procedure task ownership & reopen gaps** → Hardened `sp_record_retest_and_update_finding` in `database/procedures/001_procedures.sql`.
11. **Missing API endpoints preventing frontend wiring** → Added `GET /auth/me`, `/organizations`, `/users`, `/targets`, `PATCH /targets/{id}/authorization`, `/scans`, `/findings`, `/findings/relationships`, `/remediation`, `/retests`, `/audit-logs`.
12. **ORM unsigned column mismatches & non-matching seed hashes** → Fixed `backend/app/models/entities.py` and `database/seed/001_seed_data.sql`.

---

## 7. Remaining Work Before Live Production Deployment

1. **Provision & verify MySQL HeatWave (private VCN, TLS):** Run `001_webfusion_mysql_heatwave.sql`, `001_procedures.sql`, `001_seed_data.sql`, and all 15 SQL reports; capture real `EXPLAIN` output.
2. **Build live admin bootstrap script:** Replace placeholder non-login seed hashes with securely generated `scrypt` credentials via CLI or secret manager (never commit passwords).
3. **Implement scan worker & crawler:** Add a background job runner with live HTTP fetching (pinning resolved IPs to defend against DNS rebinding), rate limiting per target, retry/backoff, and an optional isolated 1-worker Playwright runner for DOMTrace.
4. **Run live FastAPI integration tests & OWASP Juice Shop benchmark:** Execute `TestClient`/pytest suite against MySQL and run authorized non-destructive scans against OWASP Juice Shop; record real findings and false positives in the test matrix.
5. **Distributed rate limiting & proxy hardening:** Pair the in-memory limiter with Nginx `limit_req` or Redis for multi-worker OCI deployments.
6. **Deploy AWS frontend + OCI backend:** Configure HTTPS TLS certificates, exact `CORS_ORIGINS`, `WEBFUSION_ENV=production`, strong `WEBFUSION_JWT_SECRET_KEY`, `WEBFUSION_ALLOW_PRIVATE_LAB_TARGETS=false`, and `WEBFUSION_DB_SSL_CA`.
