# WebFusion — Normalization Analysis (UNF → 1NF → 2NF → 3NF)

This document demonstrates rigorously—using functional dependencies (FDs), candidate keys, decomposition proofs, and concrete anomaly examples—how the WebFusion 27-table relational schema satisfies **First Normal Form (1NF)**, **Second Normal Form (2NF)**, and **Third Normal Form (3NF)** (and achieves **BCNF** for every relation).

---

## 1. Worked End-to-End Example: Unnormalized Vulnerability Report → 3NF

### 1.1 Unnormalized Form (UNF)

Suppose a naive security tool dumped its entire assessment into a single spreadsheet/table:

```text
RAW_SECURITY_REPORT(
  scan_id, scan_profile, app_id, app_name, org_id, org_name,
  target_url, endpoint_list, js_asset_list,
  pkg_name, pkg_version, cve_list,
  detector_code, scanner_engine, cwe_id, default_severity,
  finding_fingerprint, finding_title, severity, finding_status,
  evidence_blobs, assigned_user_email, assigned_user_name, task_status, retest_history
)
```

**Defects in UNF:**
1. Repeating groups and multi-valued cells (`endpoint_list`, `js_asset_list`, `cve_list`, `evidence_blobs`, `retest_history`).
2. **Insertion Anomaly:** Cannot register a new detector rule (`test_cases`) or new organization (`organizations`) until a scan has actually run and generated a finding.
3. **Update Anomaly:** Changing an organization's `org_name` or a user's `full_name` requires updating thousands of finding rows; partial updates leave contradictory data.
4. **Deletion Anomaly:** Deleting the last finding for an application erases the application, its authorized target, its organization, and the detector metadata.

---

### 1.2 First Normal Form (1NF)

**Rule:** Every attribute holds an atomic (indivisible) value; no repeating groups; every relation has a primary key.

**Transformations applied in WebFusion:**
- `endpoint_list` → atomic rows in `endpoints` (`http_method`, `normalized_path`, `full_url`), linked to `findings` via `finding_endpoints`.
- `js_asset_list` → atomic rows in `js_assets` (`asset_url`, `asset_kind`, ...), linked to `findings` via `finding_js_assets`.
- `parameters` separated from endpoint query strings (`param_name`, `param_location`, `inferred_data_type`).
- `cve_list` → atomic rows in `vulnerability_advisories` linked via `dependency_advisories`.
- `evidence_blobs` → atomic rows in `finding_evidence` (`evidence_type`, `content_sanitized`, `content_hash`).
- `retest_history` → atomic chronological rows in `retest_results`.
- `js_asset` → API call references decomposed into atomic rows in `js_asset_endpoints`.
- **Nuance on `JSON` columns:** Only genuinely semi-structured, non-queried auxiliary payloads (`checkpoint_state`, `metadata_json`, `supporting_evidence`, `details_json`) use MySQL `JSON`. Every business key, status, score, timestamp, and filterable attribute is a strictly typed atomic SQL column.

---

### 1.3 Second Normal Form (2NF)

**Rule:** Relation is in 1NF and **no non-prime attribute is partially dependent on any proper subset of a candidate key** (applies to tables with composite keys).

#### Example A — `DEPENDENCY_ADVISORIES` & `DEPENDENCIES`

Consider a candidate 1NF table that combines packages and advisories:

```text
RAW_PKG_VULN(js_asset_id, ecosystem, package_name, detected_version, external_advisory_code,
             manifest_source, is_direct, severity, affected_version_range, remediation_version, match_confidence)
```
Composite PK: `(js_asset_id, ecosystem, package_name, detected_version, external_advisory_code)`

**Partial Dependencies (violate 2NF):**
- `FD1: {js_asset_id, ecosystem, package_name, detected_version} → {manifest_source, is_direct}` (depends only on 4 of 5 key attributes)
- `FD2: {external_advisory_code} → {severity, affected_version_range, remediation_version}` (depends only on 1 of 5 key attributes)
- Only `match_confidence` depends on the **full** composite key.

**Lossless Decomposition to 2NF (and 3NF):**
1. `dependencies(dependency_id PK, js_asset_id FK, ecosystem, package_name, detected_version, manifest_source, is_direct, ...)` with alternate key `UK1(js_asset_id, ecosystem, package_name, detected_version)`.
2. `vulnerability_advisories(advisory_id PK, external_advisory_code UK, ecosystem, package_name, advisory_source, affected_version_range, remediation_version, severity, cvss_base_score, summary, published_at, cached_at)`.
3. `dependency_advisories(dependency_id PK/FK, advisory_id PK/FK, match_confidence, match_method, matched_at)`.

*Result:* Zero partial dependencies. `manifest_source` is stored once per `(js_asset, package, version)`. Advisory metadata is stored once per CVE/GHSA.

#### Example B — `FINDING_ENDPOINTS` & `FINDING_JS_ASSETS`

- `finding_endpoints` has composite PK `(finding_id, endpoint_id)`. Non-prime attributes `parameter_id`, `impact_role`, and `created_at` depend on the **entire pair** `(finding_id, endpoint_id)` — e.g., the same endpoint may be `PRIMARY` for Finding 1 and `RELATED_API` for Finding 2. **No partial dependency.**
- `finding_js_assets` has composite PK `(finding_id, js_asset_id)`. Attributes `source_location`, `sink_location`, `function_context`, and `impact_role` depend on the **entire pair** `(finding_id, js_asset_id)`. **No partial dependency.**

#### Example C — `ORGANIZATION_MEMBERSHIPS`

Alternate natural key: `(organization_id, user_id)`. Surrogate PK: `membership_id`.
- `role_id`, `invited_by_user_id`, `membership_status`, `joined_at` depend on the **full pair** `(organization_id, user_id)` — a user can be `ADMIN` in Org A and `VIEWER` in Org B.
- If `user_full_name` or `org_name` had been stored here, partial dependencies `{user_id} → user_full_name` and `{organization_id} → org_name` would violate 2NF. Both are kept strictly in `users` and `organizations`.

---

### 1.4 Third Normal Form (3NF)

**Rule:** Relation is in 2NF and **no non-prime attribute is transitively dependent on any candidate key** (for every non-trivial FD `X → A`, either `X` is a superkey or `A` is a prime attribute).

#### Example A — Transitive Dependency in `FINDINGS`

Suppose `findings` had included `detector_code`, `scanner_engine`, `cwe_id`, and `owasp_category`:
- `FD1: {finding_id} → {test_case_id}`
- `FD2: {test_case_id} → {detector_code, scanner_engine, cwe_id, owasp_category}`
- Therefore `{finding_id} → {cwe_id}` transitively via `test_case_id` (**violates 3NF**).

**Fix:** `findings` stores only `test_case_id FK`. All detector catalog attributes live exclusively in `test_cases`. Updating `owasp_category` for `WS-SQLI-001` touches **1 row**, not 10,000 findings.

#### Example B — Transitive Dependency in `APPLICATIONS` & `SCAN_JOBS`

Suppose `scan_jobs` had included `organization_name` or `base_url`:
- `{scan_id} → {application_id} → {organization_id} → {organization_name}`
- `{scan_id} → {target_id} → {base_url}`

**Fix:** `scan_jobs` retains only `application_id FK` and `target_id FK`. Note: keeping `application_id` directly on `scan_jobs` allows indexing scans by application without joining `authorized_targets` (validated at application service layer to ensure `target.application_id == scan_job.application_id`).

#### Example C — Transitive Dependency in `USERS` vs `USER_ROLES`

Suppose `users` held `role_code` and `can_launch_scans`:
- `{user_id} → {role_code} → {can_launch_scans, can_authorize_targets, ...}`

**Fix:** Role permissions live strictly in `user_roles`, linked per-organization through `organization_memberships`. Modifying a role's permissions updates **1 row** in `user_roles`.

#### Example D — Elimination of Derived Attributes (Zero Update Anomalies)

Storing `occurrence_count` on `findings` creates a functional dependency from aggregate rows in `finding_occurrences` into `findings`. Storing `duration_seconds` on `scan_jobs` creates `{started_at, completed_at} → {duration_seconds}` (transitive derivation).
- Both are **excluded** from base tables and exposed via read-only SQL views (`v_finding_summary`, `v_scan_summary`) so base tables remain strictly 3NF.
- **Documented Performance Exception (Controlled Checkpoint / Caching):** `scan_module_runs.duration_ms` records the wall-clock duration measured by the Python engine (may exclude paused time) and `items_discovered`/`tests_executed`/`findings_emitted` serve as live telemetry counters updated atomically when a module finishes (or checkpoints) to avoid `COUNT(*)` locks across large `test_executions` tables during polling. All authoritative report counts still aggregate directly over `findings`, `finding_occurrences`, `endpoints`, and `js_assets`.

---

## 2. Functional Dependencies & Candidate Keys Across All 27 Tables

| # | Table | Primary Key | Other Candidate / Alternate Keys | Core Functional Dependencies (non-trivial) | Normal Form |
|---|---|---|---|---|---|
| 1 | `organizations` | `organization_id` | `{slug}` | `organization_id → all`; `slug → all` | BCNF / 3NF |
| 2 | `user_roles` | `role_id` | `{role_code}`, `{role_name}` | `role_id → all`; `role_code → all`; `role_name → all` | BCNF / 3NF |
| 3 | `users` | `user_id` | `{email}` | `user_id → all`; `email → all` | BCNF / 3NF |
| 4 | `organization_memberships` | `membership_id` | `{organization_id, user_id}` | `{organization_id, user_id} → {role_id, invited_by_user_id, membership_status, joined_at, updated_at}` | BCNF / 3NF |
| 5 | `applications` | `application_id` | `{organization_id, app_code}`, `{organization_id, application_name}` | `application_id → all`; `{organization_id, app_code} → all` | BCNF / 3NF |
| 6 | `authorized_targets` | `target_id` | `{application_id, protocol, normalized_host, port, scope_pattern}` | `target_id → all`; composite scope tuple → all` | BCNF / 3NF |
| 7 | `scan_jobs` | `scan_id` | — | `scan_id → all` | BCNF / 3NF |
| 8 | `scan_module_runs` | `module_run_id` | `{scan_id, module_name}` | `{scan_id, module_name} → all` | 3NF (counters noted above) |
| 9 | `web_pages` | `page_id` | `{application_id, url_hash}` | `{application_id, url_hash} → all`; `url → url_hash` (deterministic hash) | BCNF / 3NF |
| 10 | `endpoints` | `endpoint_id` | `{application_id, endpoint_hash}` | `{application_id, endpoint_hash} → all`; `{http_method, full_url} → endpoint_hash` (hash) | BCNF / 3NF |
| 11 | `parameters` | `parameter_id` | `{endpoint_id, param_location, param_name}` | `{endpoint_id, param_location, param_name} → all` | BCNF / 3NF |
| 12 | `js_assets` | `js_asset_id` | `{application_id, url_hash}` | `{application_id, url_hash} → all`; `asset_url → url_hash` (hash) | BCNF / 3NF |
| 13 | `js_asset_endpoints` | `js_endpoint_ref_id` | `{js_asset_id, endpoint_id, reference_type}` | `{js_asset_id, endpoint_id, reference_type} → all` | BCNF / 3NF |
| 14 | `vulnerability_advisories` | `advisory_id` | `{external_advisory_code}` | `external_advisory_code → all` | BCNF / 3NF |
| 15 | `dependencies` | `dependency_id` | `{js_asset_id, ecosystem, package_name, detected_version}` | `{js_asset_id, ecosystem, package_name, detected_version} → {manifest_source, is_direct, first_seen_at, last_seen_at}` | BCNF / 3NF |
| 16 | `dependency_advisories` | `{dependency_id, advisory_id}` | — | `{dependency_id, advisory_id} → {match_confidence, match_method, matched_at}` | BCNF / 3NF |
| 17 | `test_cases` | `test_case_id` | `{detector_code}` | `detector_code → all` | BCNF / 3NF |
| 18 | `test_executions` | `test_execution_id` | — | `test_execution_id → all` | BCNF / 3NF |
| 19 | `findings` | `finding_id` | `{application_id, fingerprint}` | `{application_id, fingerprint} → all` | BCNF / 3NF |
| 20 | `finding_occurrences` | `occurrence_id` | `{finding_id, test_execution_id}` | `{finding_id, test_execution_id} → {module_run_id, is_duplicate, raw_severity, raw_confidence_score, detected_at}` | BCNF / 3NF |
| 21 | `finding_endpoints` | `{finding_id, endpoint_id}` | — | `{finding_id, endpoint_id} → {parameter_id, impact_role, created_at}` | BCNF / 3NF |
| 22 | `finding_js_assets` | `{finding_id, js_asset_id}` | — | `{finding_id, js_asset_id} → {source_location, sink_location, function_context, impact_role, created_at}` | BCNF / 3NF |
| 23 | `finding_evidence` | `evidence_id` | — | `evidence_id → all`; `content_sanitized → content_hash` (integrity digest) | BCNF / 3NF |
| 24 | `finding_relationships` | `relationship_id` | `{source_finding_id, target_finding_id, relationship_type}` | `{source_finding_id, target_finding_id, relationship_type} → all` | BCNF / 3NF |
| 25 | `remediation_tasks` | `task_id` | — | `task_id → all` | BCNF / 3NF |
| 26 | `retest_results` | `retest_id` | — | `retest_id → all` | BCNF / 3NF |
| 27 | `audit_logs` | `audit_log_id` | — | `audit_log_id → all` | BCNF / 3NF |

> **Note on Deterministic Hash Columns (`url_hash`, `endpoint_hash`, `content_hash`):** Strictly speaking, `url → url_hash` is a computed SHA-256 digest used to enforce `UNIQUE` constraints on `VARCHAR(1024)` columns under InnoDB's 3072-byte index key ceiling. It is immutable after insert and never edited independently, so it introduces no practical update anomaly; alternatively, it acts as the canonical uniqueness proxy for the URL.

---

## 3. Anomaly Prevention Summary

| Anomaly Type | Example Before Normalization | How 3NF Prevents It in WebFusion |
|---|---|---|
| **Insertion Anomaly** | Cannot add a new `USER_ROLE` or `TEST_CASE` without inserting a dummy user or scan. | `user_roles`, `test_cases`, and `vulnerability_advisories` are independent master tables. |
| **Update Anomaly** | Changing a CVE's `remediation_version` or an app's `criticality` requires scanning and rewriting hundreds of finding records. | Updated in **1 row** inside `vulnerability_advisories` or `applications`; joined dynamically on read. |
| **Deletion Anomaly** | Deleting an obsolete `finding` wipes out the `endpoint`, `js_asset`, and `authorized_target` it referenced. | Foreign keys on `finding_endpoints` / `finding_js_assets` cascade only the bridge rows; parent assets and targets remain intact. |

---

## 4. Controlled Trade-Off: Normalization vs. Query Complexity (WP2)

Higher normalization increases join depth (e.g., querying critical findings per organization with affected endpoint URLs joins `organizations → applications → findings → test_cases → finding_endpoints → endpoints`). WebFusion resolves this conflict **without sacrificing 3NF**:
1. Composite covering indexes on high-cardinality filter/join keys (`(application_id, severity, finding_status)`, `(finding_id, is_duplicate)`).
2. Reusable SQL views (`v_finding_summary`, `v_scan_summary`, `v_org_security_posture`) encapsulating multi-table joins for FastAPI repositories and the Database Lab demonstrations.
3. Optional HeatWave columnar acceleration (secondary engine) evaluated in Phase 4 query-plan analysis.
