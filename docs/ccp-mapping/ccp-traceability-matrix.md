# WebFusion — CY4511 Database Systems Lab CCP Traceability Matrix

**University:** Capital University of Science and Technology (CUST)  
**Course:** CY4511 — Database Systems Lab  
**Project:** Complex Computing Problem (CCP · Maximum Marks: 40)

---

## 1. Academic Ambiguities & Discrepancies Requiring Instructor Clarification

Per the official CY4511 CCP specification, the following discrepancies are **explicitly preserved without silent alteration** and flagged for instructor confirmation:

1. **Graduate Attributes (PLO) vs. CLO-to-PLO Mapping Discrepancy:**
   - Summary graduate attribute list names: `PLO-1`, `PLO-3`, `PLO-5`, `PLO-7`.
   - Detailed CLO mapping table (pages 2 and 5) specifies:
     - **CLO-1 (C3) → PLO-1:** Apply fundamental database concepts, data models, relational algebra, SQL, and database management techniques to perform given database operations.
     - **CLO-2 (P2) → PLO-5:** Use database management software tools, including Oracle, MS Access, SQL, and PL/SQL environments, to implement and verify database operations and queries.
     - **CLO-3 (P3) → PLO-4:** Construct and implement database solutions using DBMS techniques, SQL, PL/SQL, and appropriate programming tools to meet given requirements or solve a complex engineering problem.
     - **CLO-4 (A2) → PLO-6:** Communicate individual and team contribution and analysis of laboratory tasks or a complex engineering problem through structured reporting and viva, considering societal and environmental impact.
   - *Action:* Confirm whether `PLO-4` and `PLO-6` supersede or coexist with `PLO-3` and `PLO-7` for grading rubric alignment.
2. **DBMS Platform (`Oracle` / `PL/SQL` vs. `OCI MySQL HeatWave`):**
   - CLO-2 and CLO-3 reference Oracle/MS Access/PL-SQL environments. WebFusion proposes **OCI MySQL HeatWave** (see `docs/database/platform-decision-mysql-heatwave.md`). Formal instructor approval is required before final deployment.

---

## 2. Official CCP Objectives → Tables, SQL Operations & Application Functionality

| Official CCP Objective | WebFusion Feature | Relevant Database Tables (Phase 1) | SQL Operations & Queries (Phase 2 Planned) | Planned API Endpoint (`/api/v1/*`) | Assessment Category |
|---|---|---|---|---|---|
| **Obj 1:** Identify a real-world problem addressable via a database-driven solution | Unified cross-layer web pentesting & vulnerability intelligence lifecycle (replacing fragmented backend/JS scanner outputs) | All 27 tables (`organizations` through `audit_logs`) | Schema DDL, ER modeling, cross-layer correlation views | `/api/v1/dashboard/summary`, `/api/v1/findings` | CCP-A, CCP-D |
| **Obj 2:** Design a normalized schema up to at least 3NF | 23 core entities + 4 strictly justified 3NF/M:N decompositions (`js_asset_endpoints`, `vulnerability_advisories`, `dependency_advisories`, `finding_occurrences`) | All 27 tables; `v_finding_summary`, `v_scan_summary`, `v_org_security_posture` | Decomposition proofs, FD verification, derived-column views (no redundant base attributes) | N/A (schema layer + `/api/v1/reports/*` views) | CCP-A, CCP-C, CCP-D |
| **Obj 3:** Correctly define PKs, FKs, and data integrity constraints | Surrogate/composite PKs, 62 FKs with explicit `ON DELETE`/`ON UPDATE`, `UNIQUE` hash/scope keys, `CHECK` constraints, triggers for Error-3823-safe no-self-loop enforcement | All 27 tables; `finding_relationships` triggers (`trg_finding_rel_no_self_bi/bu`) | `PRIMARY KEY`, `FOREIGN KEY`, `UNIQUE`, `CHECK`, `BEFORE INSERT/UPDATE` triggers with `SIGNAL SQLSTATE '45000'` | Enforced globally; surfaced via HTTP 400/409 validation errors | CCP-A, CCP-B, CCP-C |
| **Obj 4:** Implement a database-driven application connected to the designed database | FastAPI + SQLAlchemy 2.x + Alembic connected over pooled TLS to OCI MySQL HeatWave; React SPA displaying live SQL-backed state | All 27 tables + `schema_migrations` | Pooled parameterized queries, transactions (`START TRANSACTION` / `COMMIT` / `ROLLBACK`), migrations | `/api/v1/health/db`, all resource routes | CCP-B, CCP-C |
| **Obj 5:** Implement all CRUD operations with validation and error handling | Full Create/Read/Update/Delete workflows with Pydantic validation, RBAC checks, confirmation dialogs, and immutable audit logging | `organizations`, `users`, `organization_memberships`, `applications`, `authorized_targets`, `scan_jobs`, `findings`, `remediation_tasks`, `audit_logs` | `INSERT`, `SELECT`, `UPDATE`, `DELETE` with FK error handling (`RESTRICT` vs `CASCADE`) | `/api/v1/applications`, `/api/v1/targets`, `/api/v1/scans`, `/api/v1/findings`, `/api/v1/remediation`, `/api/v1/users` | CCP-B |
| **Obj 6:** Use relationships, joins, and subqueries for data retrieval and analysis | 15 SQL-backed analytics reports + Database Lab demonstration page + cross-layer correlation explorer | `organizations`, `applications`, `scan_jobs`, `scan_module_runs`, `endpoints`, `js_assets`, `js_asset_endpoints`, `findings`, `finding_occurrences`, `finding_relationships`, `remediation_tasks`, `retest_results`, `test_cases` | `INNER JOIN`, `LEFT JOIN`, `RIGHT JOIN`, self-join (`finding_relationships`), correlated/nested subqueries, `EXISTS`/`NOT EXISTS`, `IN`, `GROUP BY`/`HAVING`, `COUNT`/`SUM`/`AVG`/`MIN`/`MAX` | `/api/v1/reports/*` (15 endpoints), `/api/v1/findings/{id}/relationships`, `/api/v1/database-lab/*` | CCP-B, CCP-C |
| **Obj 7:** Evaluate functionality, reliability, performance, and accuracy through testing | Constraint/integrity pytest suite, unit/integration/E2E tests against authorized lab target (e.g., OWASP Juice Shop), `EXPLAIN` query-plan benchmarks | All 27 tables + composite/hash indexes (`url_hash`, `endpoint_hash`, `fingerprint`) | `EXPLAIN` / `EXPLAIN ANALYZE` before & after indexing; rollback & constraint-violation test assertions | `/api/v1/health`, `/api/v1/database-lab/explain` | CCP-B, CCP-C, CCP-D |

---

## 3. Mapping All 15 Required SQL Reports (Part 9.3)

| # | Official Report Requirement | Primary Tables | Key SQL Constructs | Planned Endpoint |
|---|---|---|---|---|
| 1 | Total applications per organization | `organizations`, `applications` | `LEFT JOIN`, `COUNT(DISTINCT)`, `GROUP BY` | `GET /api/v1/reports/apps-per-org` |
| 2 | Total scans per application | `applications`, `scan_jobs` | `LEFT JOIN`, `COUNT`, `GROUP BY` | `GET /api/v1/reports/scans-per-app` |
| 3 | Latest scan for each application | `applications`, `scan_jobs` | Correlated subquery (`MAX(queued_at)`) / window `ROW_NUMBER()` | `GET /api/v1/reports/latest-scans` |
| 4 | Critical findings per application | `applications`, `findings` | `LEFT JOIN` filtered `severity='CRITICAL'`, `COUNT`, `GROUP BY` | `GET /api/v1/reports/critical-findings-per-app` |
| 5 | Findings grouped by severity | `findings` | `COUNT`, `GROUP BY severity`, `ORDER BY FIELD(...)` | `GET /api/v1/reports/findings-by-severity` |
| 6 | Findings grouped by scanner | `findings`, `test_cases` | `INNER JOIN`, `COUNT`, `GROUP BY scanner_engine` | `GET /api/v1/reports/findings-by-scanner` |
| 7 | Endpoints with highest finding counts | `endpoints`, `finding_endpoints`, `findings` | Multi-table `JOIN`, `GROUP BY`, `HAVING`, `ORDER BY DESC` | `GET /api/v1/reports/top-vulnerable-endpoints` |
| 8 | Applications with no completed scans | `applications`, `scan_jobs` | `NOT EXISTS` subquery (`scan_status='COMPLETED'`) | `GET /api/v1/reports/apps-without-completed-scans` |
| 9 | Open remediation tasks | `remediation_tasks`, `findings`, `users` | `INNER/LEFT JOIN`, `WHERE task_status IN (...)` | `GET /api/v1/reports/open-remediation-tasks` |
| 10 | Findings fixed after retesting | `findings`, `retest_results` | `EXISTS` / `INNER JOIN` on `retest_outcome='FIXED'` | `GET /api/v1/reports/findings-fixed-after-retest` |
| 11 | Findings that remain unresolved | `findings` | Filter `finding_status NOT IN ('FIXED','FALSE_POSITIVE','ACCEPTED_RISK')` | `GET /api/v1/reports/unresolved-findings` |
| 12 | Duplicate finding statistics | `findings`, `finding_occurrences`, `scan_module_runs` | `COUNT`, `SUM(is_duplicate)`, ratio calculation via `finding_occurrences` | `GET /api/v1/reports/duplicate-finding-stats` |
| 13 | Correlated finding statistics | `finding_relationships`, `findings` | Self-join `findings f1` ↔ `findings f2`, `GROUP BY relationship_type` | `GET /api/v1/reports/correlated-finding-stats` |
| 14 | Average scan duration | `scan_jobs` (via `v_scan_summary`) | `AVG(TIMESTAMPDIFF(SECOND, started_at, completed_at))`, `MIN`, `MAX` | `GET /api/v1/reports/avg-scan-duration` |
| 15 | Monthly scan activity | `scan_jobs` | `DATE_FORMAT(queued_at, '%Y-%m')`, `COUNT`, `SUM` by status | `GET /api/v1/reports/monthly-scan-activity` |

---

## 4. CCP Attributes (WP1, WP2, WP3, WP7)

- **WP1 — Depth of Knowledge:** 27-table BCNF/3NF schema, 62 FKs, formal FD proofs, Error-3823 trigger design, SHA-256 index optimization, cross-layer web/JS vulnerability modeling.
- **WP2 — Range of Conflicting Requirements:**
  - *Normalization vs. Join Depth* → Resolved via 3NF base tables + composite indexes + read-only views (`v_finding_summary`, `v_scan_summary`, `v_org_security_posture`).
  - *Scanner Coverage vs. 2 OCPU / 12 GB OCI Limit* → `scan_jobs.max_concurrency`, `max_pages`, `authorized_targets.max_requests_per_sec`, single Playwright worker.
  - *Deduplication vs. Audit Provenance* → Canonical `findings` (unique `fingerprint`) paired with `finding_occurrences` preserving every original execution.
  - *Managed MySQL HeatWave vs. Academic Oracle/PL-SQL Wording* → Explicitly documented in `platform-decision-mysql-heatwave.md`.
- **WP3 — Depth of Analysis:** Comparative DBMS selection, InnoDB key-length byte analysis (`CHAR(64) ascii_bin` = 64 B vs. 256 B `utf8mb4`), MySQL Error 3823 analysis, planned `EXPLAIN` query benchmarks and false-positive/false-negative evaluation.
- **WP7 — Interdependence:** `React (AWS EC2)` → `FastAPI (OCI VM)` → `MySQL HeatWave` ← `Worker` → `WebQila` + `DOMTrace` → `Intelligence Engine` → `Remediation/Retesting` → `Reports & Audit Logs`.

---

## 5. Sustainable Development Goals (SDGs)

- **SDG-4 (Quality Education):** Provides a hands-on, open-standard academic lab platform demonstrating normalized database design, SQL analytics, and ethical cybersecurity testing.
- **SDG-9 (Industry, Innovation and Infrastructure):** Strengthens resilient web infrastructure by unifying backend/frontend vulnerability detection and reducing fragmented security workflows.
- **SDG-11 (Sustainable Cities and Communities):** Improves security of digital public/community services via authorized, repeatable vulnerability verification and right-sized low-footprint cloud deployment (2 OCPU / 12 GB).
