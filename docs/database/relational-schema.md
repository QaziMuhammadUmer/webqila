# WebFusion — Formal Relational Schema (MySQL HeatWave · 3NF)

**Target DBMS:** OCI MySQL HeatWave (MySQL 8.0 / 8.4 compatible, `InnoDB`, `utf8mb4_0900_ai_ci`)  
**Total Relations:** 27 (23 core CCP entities + 4 strictly justified 3NF / M:N decomposition entities)

> **Notation:** `PK` = Primary Key · `FK` = Foreign Key · `UK` = Unique Key (composite groups numbered `UK1`, `UK2`) · `NN` = `NOT NULL` · `?` = Nullable · `TRG` = Trigger-enforced rule.

---

## Justification for the 4 Additional Normalized Entities

The baseline entity inventory specifies 23 entities. Exactly **4** additional tables are introduced—each strictly justified by normalization theory (1NF/2NF/3NF) or M:N relationship resolution required by WebFusion's core intelligence features:

| # | Added Relation | Technical Justification |
|---|---|---|
| 24 | `js_asset_endpoints` | Resolves the M:N cross-layer relationship between `js_assets` and `endpoints` (a frontend bundle invokes many API routes; one route is invoked by many scripts) required for Part 7.3 correlation without violating 1NF. |
| 25 | `vulnerability_advisories` | Eliminates transitive dependency (`external_advisory_code → severity, affected_version_range, remediation_version, advisory_source, cvss_base_score, summary`) from `dependencies`, achieving 3NF and preventing CVE update/insertion anomalies. |
| 26 | `dependency_advisories` | Resolves the M:N relationship between `dependencies` and `vulnerability_advisories` (one vulnerable package version can match multiple CVEs; one CVE affects multiple assets/apps) without duplicating `manifest_source` or `is_direct`. |
| 27 | `finding_occurrences` | Resolves the M:N relationship between deduplicated `findings` and `test_executions` / `scan_module_runs`, preserving full original scanner provenance (Part 7.2) and powering Report #12 (duplicate finding statistics) with zero denormalized counters. |

---

## Group 1 — Organization, Access Control & Governance

```text
ORGANIZATIONS(
  organization_id PK,
  organization_name NN,
  slug UK NN,
  industry ?,
  contact_email NN,
  is_active NN,
  created_at NN,
  updated_at NN
)

USER_ROLES(
  role_id PK,
  role_code UK NN,
  role_name UK NN,
  description NN,
  can_manage_org NN,
  can_authorize_targets NN,
  can_launch_scans NN,
  can_manage_findings NN,
  can_view_audit_logs NN,
  created_at NN
)

USERS(
  user_id PK,
  email UK NN,
  full_name NN,
  password_hash NN,
  is_active NN,
  is_platform_admin NN,
  last_login_at ?,
  created_at NN,
  updated_at NN
)

ORGANIZATION_MEMBERSHIPS(
  membership_id PK,
  organization_id FK->ORGANIZATIONS(organization_id) UK1 NN,
  user_id FK->USERS(user_id) UK1 NN,
  role_id FK->USER_ROLES(role_id) NN,
  invited_by_user_id FK->USERS(user_id) ?,
  membership_status NN,
  joined_at NN,
  updated_at NN
)

AUDIT_LOGS(
  audit_log_id PK,
  organization_id FK->ORGANIZATIONS(organization_id) ?,
  actor_user_id FK->USERS(user_id) ?,
  action_type NN,
  entity_type NN,
  entity_id ?,
  outcome NN,
  source_ip ?,
  user_agent ?,
  details_json ?,
  created_at NN
)
```

---

## Group 2 — Application, Authorized Scope & Scan Orchestration

```text
APPLICATIONS(
  application_id PK,
  organization_id FK->ORGANIZATIONS(organization_id) UK1 UK2 NN,
  created_by_user_id FK->USERS(user_id) ?,
  application_name UK2 NN,
  app_code UK1 NN,
  description ?,
  environment NN,
  criticality NN,
  lifecycle_status NN,
  created_at NN,
  updated_at NN
)

AUTHORIZED_TARGETS(
  target_id PK,
  application_id FK->APPLICATIONS(application_id) UK1 NN,
  authorized_by_user_id FK->USERS(user_id) NN,
  base_url NN,
  normalized_host UK1 NN,
  port UK1 NN,
  protocol UK1 NN,
  scope_pattern UK1 NN,
  verification_method NN,
  authorization_status NN,
  allow_private_ip NN,
  max_requests_per_sec NN,
  authorized_at ?,
  expires_at ?,
  notes ?,
  created_at NN,
  updated_at NN
)

SCAN_JOBS(
  scan_id PK,
  application_id FK->APPLICATIONS(application_id) NN,
  target_id FK->AUTHORIZED_TARGETS(target_id) NN,
  triggered_by_user_id FK->USERS(user_id) NN,
  scan_profile NN,
  run_webqila NN,
  run_domtrace NN,
  run_intelligence NN,
  scan_status NN,
  progress_percent NN,
  max_concurrency NN,
  max_pages NN,
  queued_at NN,
  started_at ?,
  completed_at ?,
  cancelled_at ?,
  error_summary ?,
  created_at NN,
  updated_at NN
)

SCAN_MODULE_RUNS(
  module_run_id PK,
  scan_id FK->SCAN_JOBS(scan_id) UK1 NN,
  module_name UK1 NN,
  module_version NN,
  run_status NN,
  items_discovered NN,
  tests_executed NN,
  findings_emitted NN,
  started_at ?,
  completed_at ?,
  duration_ms ?,
  error_message ?,
  checkpoint_state ?,
  created_at NN,
  updated_at NN
)
```

---

## Group 3 — Asset Discovery, Cross-Layer References & Dependencies

```text
WEB_PAGES(
  page_id PK,
  application_id FK->APPLICATIONS(application_id) UK1 NN,
  discovered_in_scan_id FK->SCAN_JOBS(scan_id) ?,
  last_seen_scan_id FK->SCAN_JOBS(scan_id) ?,
  url NN,
  url_hash UK1 NN,
  page_title ?,
  http_status ?,
  content_type ?,
  content_length ?,
  crawl_depth NN,
  discovery_source NN,
  has_forms NN,
  first_seen_at NN,
  last_seen_at NN
)

ENDPOINTS(
  endpoint_id PK,
  application_id FK->APPLICATIONS(application_id) UK1 NN,
  page_id FK->WEB_PAGES(page_id) ?,
  discovered_in_scan_id FK->SCAN_JOBS(scan_id) ?,
  last_seen_scan_id FK->SCAN_JOBS(scan_id) ?,
  http_method NN,
  normalized_path NN,
  full_url NN,
  endpoint_hash UK1 NN,
  endpoint_type NN,
  auth_required ?,
  last_http_status ?,
  response_content_type ?,
  discovery_source NN,
  first_seen_at NN,
  last_seen_at NN
)

PARAMETERS(
  parameter_id PK,
  endpoint_id FK->ENDPOINTS(endpoint_id) UK1 NN,
  param_name UK1 NN,
  param_location UK1 NN,
  inferred_data_type NN,
  is_sensitive NN,
  is_required NN,
  sample_value_redacted ?,
  first_seen_at NN,
  last_seen_at NN
)

JS_ASSETS(
  js_asset_id PK,
  application_id FK->APPLICATIONS(application_id) UK1 NN,
  page_id FK->WEB_PAGES(page_id) ?,
  discovered_in_scan_id FK->SCAN_JOBS(scan_id) ?,
  last_seen_scan_id FK->SCAN_JOBS(scan_id) ?,
  asset_url NN,
  url_hash UK1 NN,
  asset_kind NN,
  is_third_party NN,
  has_source_map NN,
  source_map_url ?,
  sha256_digest ?,
  byte_size ?,
  sri_integrity ?,
  ast_parse_status NN,
  first_seen_at NN,
  last_seen_at NN
)

JS_ASSET_ENDPOINTS(
  js_endpoint_ref_id PK,
  js_asset_id FK->JS_ASSETS(js_asset_id) UK1 NN,
  endpoint_id FK->ENDPOINTS(endpoint_id) UK1 NN,
  scan_id FK->SCAN_JOBS(scan_id) ?,
  reference_type UK1 NN,
  source_line ?,
  source_column ?,
  confidence_score NN,
  evidence_snippet ?,
  created_at NN
)

VULNERABILITY_ADVISORIES(
  advisory_id PK,
  external_advisory_code UK NN,
  ecosystem NN,
  package_name NN,
  advisory_source NN,
  affected_version_range NN,
  remediation_version ?,
  severity NN,
  cvss_base_score ?,
  summary NN,
  published_at ?,
  cached_at NN
)

DEPENDENCIES(
  dependency_id PK,
  js_asset_id FK->JS_ASSETS(js_asset_id) UK1 NN,
  ecosystem UK1 NN,
  package_name UK1 NN,
  detected_version UK1 NN,
  manifest_source NN,
  is_direct NN,
  first_seen_at NN,
  last_seen_at NN
)

DEPENDENCY_ADVISORIES(
  dependency_id PK FK->DEPENDENCIES(dependency_id) NN,
  advisory_id PK FK->VULNERABILITY_ADVISORIES(advisory_id) NN,
  match_confidence NN,
  match_method NN,
  matched_at NN
)
```

---

## Group 4 — Detector Catalog, Executions, Findings & Cross-Layer Intelligence

```text
TEST_CASES(
  test_case_id PK,
  detector_code UK NN,
  scanner_engine NN,
  vulnerability_category NN,
  cwe_id ?,
  owasp_category ?,
  test_name NN,
  description NN,
  default_severity NN,
  is_active_probe NN,
  is_enabled NN,
  remediation_template NN,
  version NN,
  created_at NN,
  updated_at NN
)

TEST_EXECUTIONS(
  test_execution_id PK,
  module_run_id FK->SCAN_MODULE_RUNS(module_run_id) NN,
  test_case_id FK->TEST_CASES(test_case_id) NN,
  endpoint_id FK->ENDPOINTS(endpoint_id) ?,
  js_asset_id FK->JS_ASSETS(js_asset_id) ?,
  parameter_id FK->PARAMETERS(parameter_id) ?,
  dependency_id FK->DEPENDENCIES(dependency_id) ?,
  execution_status NN,
  payload_summary ?,
  executed_at NN,
  duration_ms ?,
  error_detail ?
)

FINDINGS(
  finding_id PK,
  application_id FK->APPLICATIONS(application_id) UK1 NN,
  test_case_id FK->TEST_CASES(test_case_id) NN,
  primary_module_run_id FK->SCAN_MODULE_RUNS(module_run_id) ?,
  fingerprint UK1 NN,
  title NN,
  description NN,
  severity NN,
  confidence NN,
  confidence_score NN,
  risk_score NN,
  finding_status NN,
  remediation_guidance NN,
  first_detected_at NN,
  last_detected_at NN,
  resolved_at ?,
  updated_at NN
)

FINDING_OCCURRENCES(
  occurrence_id PK,
  finding_id FK->FINDINGS(finding_id) UK1 NN,
  test_execution_id FK->TEST_EXECUTIONS(test_execution_id) UK1 NN,
  module_run_id FK->SCAN_MODULE_RUNS(module_run_id) NN,
  is_duplicate NN,
  raw_severity NN,
  raw_confidence_score NN,
  detected_at NN
)

FINDING_ENDPOINTS(
  finding_id PK FK->FINDINGS(finding_id) NN,
  endpoint_id PK FK->ENDPOINTS(endpoint_id) NN,
  parameter_id FK->PARAMETERS(parameter_id) ?,
  impact_role NN,
  created_at NN
)

FINDING_JS_ASSETS(
  finding_id PK FK->FINDINGS(finding_id) NN,
  js_asset_id PK FK->JS_ASSETS(js_asset_id) NN,
  source_location ?,
  sink_location ?,
  function_context ?,
  impact_role NN,
  created_at NN
)

FINDING_EVIDENCE(
  evidence_id PK,
  finding_id FK->FINDINGS(finding_id) NN,
  test_execution_id FK->TEST_EXECUTIONS(test_execution_id) ?,
  evidence_type NN,
  title NN,
  content_sanitized NN,
  content_hash NN,
  file_location ?,
  line_number ?,
  column_number ?,
  metadata_json ?,
  captured_at NN
)

FINDING_RELATIONSHIPS(
  relationship_id PK,
  source_finding_id FK->FINDINGS(finding_id) UK1 TRG NN,
  target_finding_id FK->FINDINGS(finding_id) UK1 TRG NN,
  relationship_type UK1 NN,
  confidence_score NN,
  correlation_rule NN,
  rationale NN,
  supporting_evidence ?,
  created_in_scan_id FK->SCAN_JOBS(scan_id) ?,
  created_at NN
)
```

---

## Group 5 — Remediation & Retesting Lifecycle

```text
REMEDIATION_TASKS(
  task_id PK,
  finding_id FK->FINDINGS(finding_id) NN,
  assigned_to_user_id FK->USERS(user_id) ?,
  created_by_user_id FK->USERS(user_id) NN,
  title NN,
  description NN,
  priority NN,
  task_status NN,
  due_date ?,
  completed_at ?,
  resolution_notes ?,
  created_at NN,
  updated_at NN
)

RETEST_RESULTS(
  retest_id PK,
  finding_id FK->FINDINGS(finding_id) NN,
  remediation_task_id FK->REMEDIATION_TASKS(task_id) ?,
  retest_scan_id FK->SCAN_JOBS(scan_id) NN,
  test_execution_id FK->TEST_EXECUTIONS(test_execution_id) ?,
  requested_by_user_id FK->USERS(user_id) NN,
  retest_outcome NN,
  previous_finding_status NN,
  new_finding_status NN,
  evidence_comparison_notes ?,
  retested_at NN
)
```

---

## Derived Values Kept Out of Base Tables (Pure 3NF)

To preserve strict 3NF and eliminate update anomalies, the following aggregates are **never stored as mutable columns** on base tables; they are computed dynamically via SQL views (`database/schema/001_webfusion_mysql_heatwave.sql`):

- Finding `occurrence_count` and `duplicate_count` → `COUNT(*)` / `SUM(is_duplicate)` over `finding_occurrences` (view `v_finding_summary`).
- Scan `duration_seconds` → `TIMESTAMPDIFF(SECOND, started_at, completed_at)` on `scan_jobs` (view `v_scan_summary`).
- Organization `total_applications` / `critical_findings` → `COUNT` aggregations across `applications` and `findings`.
- Advisory count per dependency → `COUNT(*)` over `dependency_advisories`.

---

## MySQL 8.0 / HeatWave Engine-Specific Integrity Note

- **Hash Key Length Optimization:** `url_hash`, `endpoint_hash`, `sha256_digest`, `fingerprint`, and `content_hash` use `CHAR(64) CHARACTER SET ascii COLLATE ascii_bin` (64 bytes vs. 256 bytes in `utf8mb4`), guaranteeing exact uniqueness on long URLs (up to 1024 chars) well inside InnoDB's 3072-byte index key ceiling.
- **No Self-Loop Constraint (`ERROR 3823`):** MySQL 8.0/HeatWave forbids referencing a column participating in an `ON DELETE` / `ON UPDATE` foreign-key referential action inside a `CHECK` constraint. Therefore, `finding_relationships.source_finding_id <> target_finding_id` is enforced by `BEFORE INSERT` and `BEFORE UPDATE` triggers using `SIGNAL SQLSTATE '45000'`.
