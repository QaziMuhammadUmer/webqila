# WebQila — Actual Database Documentation

This document describes the **actual implemented relational schema** of **WebQila** across:

- **Production DDL:** `database/schema/001_webqila_mysql_heatwave.sql` (MySQL 8.0+ / 8.4 HeatWave, InnoDB, `utf8mb4_0900_ai_ci`)
- **ORM Models:** `backend/app/models/entities.py` (SQLAlchemy 2.x, portable across MySQL HeatWave and SQLite development)
- **Migrations:** `backend/alembic/versions/0001_webqila_initial.py` and `0002_sync_constraints_and_indexes.py`
- **Reference Seed:** `database/seed/001_seed_data.sql` and `backend/app/db/bootstrap.py` (**roles, 17 detector definitions, and default safety settings only — zero demo users, targets, scans, or findings**)

Schema parity between ORM models and MySQL DDL is automatically verified by `scripts/generate_actual_erd.py` (14 tables, 139 columns, 24 foreign keys, 2 SQL views).

## ERD Deliverables

| File | Format | Purpose |
| :--- | :--- | :--- |
| `docs/database/WebQila-Actual-ERD.drawio` | diagrams.net XML | Editable source ERD with domain lanes and Crow's-Foot connectors |
| `docs/database/WebQila-Actual-ERD.pdf` | Vector PDF | Printable landscape diagram with title, legend, PK/FK/UQ tags, and `ON DELETE` rules |
| `docs/database/WebQila-Actual-ERD.png` | High-Res PNG | Rasterized preview export (generated from the PDF via Ghostscript) |

> **Important Note on Reports:** There is **no stored `reports` table**. All 10 analytical SQL reports execute dynamically as parameterized queries against the operational tables and SQL views (`backend/app/api/v1/router.py` and `admin_router.py`).

---

## 1. Domain Summary & Table Catalog (14 Tables)

### A. Identity & RBAC (4 Tables)

| Table | Purpose | PK | Unique Constraints | Key Checks & Indexes |
| :--- | :--- | :--- | :--- | :--- |
| `organizations` | Tenant/workspace boundary owning targets and scoping memberships | `organization_id` | `uq_orgs_slug (slug)` | `chk_orgs_active` (`0,1`) |
| `user_roles` | RBAC permission templates (`ADMIN`, `SECURITY_ANALYST`, `DEVELOPER`, `AUDITOR`, `VIEWER`) | `role_id` | `uq_roles_code (role_code)` | `chk_roles_code` |
| `users` | Registered accounts with Argon2/bcrypt password hashes and platform-admin flag | `user_id` | `uq_users_email (email)` | `chk_users_active`, `chk_users_status`, `chk_users_platform_admin` |
| `organization_memberships` | Resolves **M:N** relationship between `organizations` and `users` with assigned role | `membership_id` | `uq_org_mem_pair (organization_id, user_id)` | `chk_mem_status` (`ACTIVE`, `INVITED`, `SUSPENDED`) |

### B. Targets & Governance (3 Tables)

| Table | Purpose | PK | Unique Constraints | Key Checks & Indexes |
| :--- | :--- | :--- | :--- | :--- |
| `targets` | Explicitly authorized scan targets with SSRF, rate-limit, and scope controls | `target_id` | `uq_targets_org_scope (organization_id, protocol, normalized_host, port, scope_pattern)` | `idx_targets_auth_status`, `idx_targets_owner`; `chk_targets_proto`, `chk_targets_env`, `chk_targets_auth`, `chk_targets_rps (1..50)`, `chk_targets_priv` |
| `audit_logs` | Immutable security and administrative audit trail (auth, target auth, scans, admin actions) | `audit_log_id` | — | `idx_audit_org_created (organization_id, created_at)`; `chk_audit_outcome` (`SUCCESS`, `DENIED`, `FAILURE`) |
| `system_settings` | Typed global platform & scanner safety limits (`max_requests_per_sec`, `registration_enabled`, etc.) | `setting_key` | PK | Natural key (`VARCHAR(80)`) |

### C. Scanning & Discovery (3 Tables)

| Table | Purpose | PK | Unique Constraints | Key Checks & Indexes |
| :--- | :--- | :--- | :--- | :--- |
| `scans` | Scan job lifecycle, profile, enabled categories, progress, duration, and summary counts | `scan_id` | — | `idx_scans_target_queued (target_id, queued_at)`, `idx_scans_status`; `chk_scans_profile`, `chk_scans_status`, `chk_scans_progress (0..100)`, `chk_scans_demo` |
| `endpoints` | Deduplicated URLs/methods discovered per target via crawling and API/JS hinting | `endpoint_id` | `uq_endpoints_target_hash (target_id, endpoint_hash)` | `chk_ep_method` (`GET..OPTIONS`) |
| `scan_tests` | Catalog of 17 native WebQila detectors plus lazily registered external ZAP/Nuclei rules | `test_id` | `uq_scan_tests_code (detector_code)` | `chk_tests_sev`, `chk_tests_cat` (includes `EXTERNAL_ZAP`, `EXTERNAL_NUCLEI`) |

### D. Findings, Evidence & Remediation (4 Tables)

| Table | Purpose | PK | Unique Constraints | Key Checks & Indexes |
| :--- | :--- | :--- | :--- | :--- |
| `vulnerabilities` | Deduplicated findings keyed by `(target_id, fingerprint)` with severity, confidence, and workflow status | `vulnerability_id` | `uq_vulns_target_fp (target_id, fingerprint)` | `idx_vulns_sev_status (severity, status)`; `chk_vuln_sev`, `chk_vuln_conf (0.00..1.00)`, `chk_vuln_status` |
| `evidence` | Sanitized HTTP snippets, header diffs, and SHA-256 content hashes per vulnerability | `evidence_id` | — | `idx_evidence_vuln (vulnerability_id)` |
| `remediation_tasks` | Actionable fix tracking and retest verification linked to findings and assignees | `task_id` | — | `idx_rem_status (task_status)`; `chk_rem_prio`, `chk_rem_status` |
| `test_executions` | Per-scan detector execution log (`PASSED`, `VULNERABLE`, `SKIPPED`, `ERROR`) and latency | `execution_id` | — | `idx_exec_scan (scan_id)`; `chk_exec_status` |

---

## 2. Foreign Keys, Cardinalities & Referential Integrity (24 FKs)

| Child Table.Column | Parent Table.Column | Cardinality | Nullable | `ON DELETE` | Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `organization_memberships.organization_id` | `organizations.organization_id` | N : 1 | No | `CASCADE` | Memberships cannot exist without their organization |
| `organization_memberships.user_id` | `users.user_id` | N : 1 | No | `CASCADE` | Removing a user cleans up org membership links |
| `organization_memberships.role_id` | `user_roles.role_id` | N : 1 | No | `RESTRICT` | Prevents deleting an active role still assigned to users |
| `targets.organization_id` | `organizations.organization_id` | N : 1 | No | `RESTRICT` | Protects target governance history from accidental org purge |
| `targets.owner_user_id` | `users.user_id` | N : 1 | No | `RESTRICT` | Preserves accountable target owner |
| `targets.authorized_by_user_id` | `users.user_id` | N : 1 | No | `RESTRICT` | Preserves authorization accountability |
| `scans.target_id` | `targets.target_id` | N : 1 | No | `RESTRICT` | Prevents erasing scan history by deleting a scanned target |
| `scans.triggered_by_user_id` | `users.user_id` | N : 1 | No | `RESTRICT` | Preserves scan launcher auditability |
| `endpoints.target_id` | `targets.target_id` | N : 1 | No | `CASCADE` | Endpoints belong strictly to a target |
| `endpoints.last_scan_id` | `scans.scan_id` | N : 0..1 | Yes | `SET NULL` | Keeps discovered endpoint record even if historical scan is removed |
| `test_executions.scan_id` | `scans.scan_id` | N : 1 | No | `CASCADE` | Execution logs belong strictly to a scan run |
| `test_executions.test_id` | `scan_tests.test_id` | N : 1 | No | `RESTRICT` | Prevents removing a detector referenced by past executions |
| `test_executions.endpoint_id` | `endpoints.endpoint_id` | N : 0..1 | Yes | `SET NULL` | Retains execution log if endpoint row is purged |
| `vulnerabilities.target_id` | `targets.target_id` | N : 1 | No | `CASCADE` | Findings are scoped strictly to a target |
| `vulnerabilities.test_id` | `scan_tests.test_id` | N : 1 | No | `RESTRICT` | Protects detector provenance of stored findings |
| `vulnerabilities.endpoint_id` | `endpoints.endpoint_id` | N : 0..1 | Yes | `SET NULL` | Retains vulnerability if endpoint record is removed |
| `vulnerabilities.last_scan_id` | `scans.scan_id` | N : 0..1 | Yes | `SET NULL` | Retains vulnerability history if scan row is removed |
| `evidence.vulnerability_id` | `vulnerabilities.vulnerability_id` | N : 1 | No | `CASCADE` | Evidence has no standalone meaning without its finding |
| `remediation_tasks.vulnerability_id` | `vulnerabilities.vulnerability_id` | N : 1 | No | `CASCADE` | Tasks are tied strictly to their vulnerability |
| `remediation_tasks.assigned_to_user_id` | `users.user_id` | N : 0..1 | Yes | `SET NULL` | Preserves task if assignee is deleted/deassigned |
| `remediation_tasks.created_by_user_id` | `users.user_id` | N : 1 | No | `RESTRICT` | Preserves accountability of task creator |
| `audit_logs.organization_id` | `organizations.organization_id` | N : 0..1 | Yes | `SET NULL` | Security audit records survive tenant removal |
| `audit_logs.actor_user_id` | `users.user_id` | N : 0..1 | Yes | `SET NULL` | Security audit records survive user deletion |
| `system_settings.updated_by_user_id` | `users.user_id` | N : 0..1 | Yes | `SET NULL` | Settings persist if the updating admin is removed |

*Note on SQLite:* Foreign key enforcement (`PRAGMA foreign_keys = ON`) is enabled automatically via a SQLAlchemy `connect` event listener in `backend/app/db/session.py` so development testing matches InnoDB referential integrity.

---

## 3. SQL Views (MySQL HeatWave DDL)

1. **`v_scan_summary`**: Joins `scans` and `targets` to expose `organization_id`, `target_name`, `scan_profile`, `scan_status`, counts, and `duration_seconds` (`TIMESTAMPDIFF`). Used by MySQL reporting (`avg-scan-duration`).
2. **`v_vulnerability_summary`**: Joins `vulnerabilities`, `targets`, `scan_tests`, and left-joins `endpoints` to produce a flattened finding overview with `detector_code`, `category`, `http_method`, and `normalized_path`.

*(In SQLite development, `router.py` uses dialect-equivalent queries over the base tables because `TIMESTAMPDIFF` and `FIELD()` are MySQL-specific.)*

---

## 4. Functional Dependencies & Normalization Analysis (1NF / 2NF / 3NF)

This analysis reflects the **actual** schema honestly, including deliberate practical exceptions:

### First Normal Form (1NF)
- **Status:** Satisfied for all relational entity attributes; **3 documented JSON exceptions**.
- Every row is uniquely identified by a primary key, and scalar columns contain single atomic values.
- **Legitimate JSON exceptions (MySQL 8.0+ / HeatWave & SQLite):**
  - `scans.enabled_checks` (`JSON` array of enabled check category strings for a scan launch snapshot).
  - `audit_logs.details_json` (`JSON` flexible metadata payload per heterogeneous audit event type).
  - `system_settings.setting_value` (`JSON` polymorphic value storing booleans or integers per setting key).

### Second Normal Form (2NF)
- **Status:** **Fully satisfied.**
- All 14 tables use a single-column primary key (`*_id` surrogate key or `setting_key` natural key). Because there are no composite primary keys, partial functional dependencies cannot occur.
- Composite business uniqueness constraints (`uq_org_mem_pair`, `uq_targets_org_scope`, `uq_endpoints_target_hash`, `uq_vulns_target_fp`) contain no non-prime attribute depending on only a subset of the candidate key:
  - `membership_status`, `role_id`, `joined_at` depend on `(organization_id, user_id)`.
  - `endpoint_hash` uniquely derives from `(http_method, canonical_url)` within a target, and `last_http_status`, `content_type`, `last_seen_at` depend on `(target_id, endpoint_hash)`.
  - Finding status, severity, occurrence count, and timestamps depend on `(target_id, fingerprint)`.

### Third Normal Form (3NF)
- **Status:** **Predominantly satisfied**, with **5 deliberate, documented denormalizations** kept for performance, indexing, or historical snapshot integrity:

| Table.Column(s) | Transitive / Derived Dependency | Why Intentionally Retained |
| :--- | :--- | :--- |
| `targets.protocol`, `normalized_host`, `port` | Derived from `targets.base_url` | Required for composite `UNIQUE` scope constraint (`uq_targets_org_scope`) and indexed SSRF/host lookups without parsing URLs in SQL |
| `endpoints.normalized_path` | Derived from `endpoints.full_url` | Enables fast `GROUP BY` aggregation in `top-endpoints` report and clean UI path display |
| `scans.endpoints_discovered`, `scans.vulns_found` | Cached aggregates of `endpoints` / `vulnerabilities` rows for a scan | Avoids expensive multi-table `COUNT(*)` joins on paginated scan history lists and dashboard summaries |
| `users.is_active` | Overlaps with `users.account_status` (`ACTIVE` vs `SUSPENDED`/`DEACTIVATED`) | Retained for fast boolean/indexed authentication gates and backward compatibility with RBAC checks |
| `vulnerabilities.remediation_guidance` | Initialized from `scan_tests.remediation_template` | Intentional point-in-time snapshot so finding-specific remediation survives future edits to global detector templates |

---

## 5. Discrepancies Found & Resolved During Schema Audit

1. **`test_executions.execution_status` CHECK mismatch:** `runner.py` previously emitted `'COMPLETED'`, violating `chk_exec_status ('PASSED', 'VULNERABLE', 'SKIPPED', 'ERROR')`. Fixed in `scanners/webqila/runner.py`.
2. **`scan_tests.category` CHECK omission:** External adapters needed `'EXTERNAL_ZAP'` and `'EXTERNAL_NUCLEI'`. Added to `001_webqila_mysql_heatwave.sql`, `entities.py`, and Alembic migration `0002_sync_constraints_and_indexes.py`.
3. **Missing ORM constraints & indexes:** `backend/app/models/entities.py` previously omitted `CheckConstraint` and secondary `Index` declarations present in the SQL DDL. Synchronized 1:1.
4. **Seed test catalog drift:** `database/seed/001_seed_data.sql` listed 11 detectors while `backend/app/db/bootstrap.py` seeded all 17. Synchronized to 17 detectors (zero demo users/targets/scans/vulns).
5. **SQLite FK enforcement:** SQLite disables foreign key checks by default. Added a SQLAlchemy `connect` event listener in `backend/app/db/session.py` executing `PRAGMA foreign_keys=ON`.
