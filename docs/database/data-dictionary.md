# WebFusion — Complete Data Dictionary (27 Tables · MySQL HeatWave)

Every column matches `database/schema/001_webfusion_mysql_heatwave.sql` exactly.

| Table | Column | Data Type | Null | Default | Keys / Constraints | Description |
|---|---|---|---|---|---|---|
| `organizations` | `organization_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate identifier for tenant organization. |
| `organizations` | `organization_name` | `VARCHAR(150)` | NO | — | — | Legal or display name of the organization. |
| `organizations` | `slug` | `VARCHAR(100)` | NO | — | `UK` | URL-safe unique organization slug. |
| `organizations` | `industry` | `VARCHAR(100)` | YES | `NULL` | — | Optional industry classification. |
| `organizations` | `contact_email` | `VARCHAR(255)` | NO | — | — | Primary security contact email. |
| `organizations` | `is_active` | `TINYINT(1)` | NO | `1` | `CHK (0,1)` | Whether the organization is active. |
| `organizations` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp (UTC, microsecond precision). |
| `organizations` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Last update timestamp. |
| `user_roles` | `role_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate role identifier. |
| `user_roles` | `role_code` | `VARCHAR(40)` | NO | — | `UK` | Canonical code (`ADMIN`, `SECURITY_ANALYST`, `DEVELOPER`, `AUDITOR`, `VIEWER`). |
| `user_roles` | `role_name` | `VARCHAR(80)` | NO | — | `UK` | Human-readable role title. |
| `user_roles` | `description` | `VARCHAR(255)` | NO | — | — | Scope and responsibility summary. |
| `user_roles` | `can_manage_org` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | RBAC flag: manage org members/settings. |
| `user_roles` | `can_authorize_targets` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | RBAC flag: approve/revoke authorized scan targets. |
| `user_roles` | `can_launch_scans` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | RBAC flag: trigger/cancel security scans. |
| `user_roles` | `can_manage_findings` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | RBAC flag: triage findings and manage remediation. |
| `user_roles` | `can_view_audit_logs` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | RBAC flag: read organization audit trail. |
| `user_roles` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Record creation timestamp. |
| `users` | `user_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate user account identifier. |
| `users` | `email` | `VARCHAR(255)` | NO | — | `UK` | Normalized lowercase login email. |
| `users` | `full_name` | `VARCHAR(150)` | NO | — | — | User display name. |
| `users` | `password_hash` | `VARCHAR(255)` | NO | — | — | Argon2id/bcrypt password hash (never plaintext). |
| `users` | `is_active` | `TINYINT(1)` | NO | `1` | `CHK (0,1)` | Account activation flag. |
| `users` | `is_platform_admin` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | Super-admin privilege flag. |
| `users` | `last_login_at` | `DATETIME(6)` | YES | `NULL` | — | Last successful login timestamp. |
| `users` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Account creation timestamp. |
| `users` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Account update timestamp. |
| `organization_memberships` | `membership_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate membership identifier. |
| `organization_memberships` | `organization_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Tenant organization reference. |
| `organization_memberships` | `user_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Member user reference. |
| `organization_memberships` | `role_id` | `BIGINT UNSIGNED` | NO | — | `FK` | Assigned RBAC role within this org. |
| `organization_memberships` | `invited_by_user_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | User who created/invited the membership. |
| `organization_memberships` | `membership_status` | `VARCHAR(20)` | NO | `'ACTIVE'` | `CHK` | `INVITED`, `ACTIVE`, `SUSPENDED`, `REMOVED`. |
| `organization_memberships` | `joined_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Membership creation timestamp. |
| `organization_memberships` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Membership update timestamp. |
| `applications` | `application_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate application identifier. |
| `applications` | `organization_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `UK2` | Owning organization. |
| `applications` | `created_by_user_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Registering user. |
| `applications` | `application_name` | `VARCHAR(150)` | NO | — | `UK2` | Unique application name inside organization. |
| `applications` | `app_code` | `VARCHAR(64)` | NO | — | `UK1` | Short unique code inside organization. |
| `applications` | `description` | `TEXT` | YES | `NULL` | — | Architecture/scope summary. |
| `applications` | `environment` | `VARCHAR(20)` | NO | `'STAGING'` | `CHK` | `DEVELOPMENT`, `STAGING`, `PRODUCTION`, `LAB`. |
| `applications` | `criticality` | `VARCHAR(20)` | NO | `'MEDIUM'` | `CHK` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. |
| `applications` | `lifecycle_status` | `VARCHAR(20)` | NO | `'ACTIVE'` | `CHK`, `IDX` | `ACTIVE`, `ARCHIVED`, `DECOMMISSIONED`. |
| `applications` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `applications` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Last update timestamp. |
| `authorized_targets` | `target_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate authorized target identifier. |
| `authorized_targets` | `application_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Parent application. |
| `authorized_targets` | `authorized_by_user_id` | `BIGINT UNSIGNED` | NO | — | `FK` | Approving authorized user. |
| `authorized_targets` | `base_url` | `VARCHAR(512)` | NO | — | — | Canonical base URL for target scope. |
| `authorized_targets` | `normalized_host` | `VARCHAR(255)` | NO | — | `UK1`, `IDX` | Lowercase FQDN or IP literal. |
| `authorized_targets` | `port` | `SMALLINT UNSIGNED` | NO | `443` | `UK1`, `CHK 1..65535` | Target port. |
| `authorized_targets` | `protocol` | `VARCHAR(10)` | NO | `'HTTPS'` | `UK1`, `CHK` | `HTTP` or `HTTPS`. |
| `authorized_targets` | `scope_pattern` | `VARCHAR(255)` | NO | `'/*'` | `UK1` | Approved path prefix/glob inside target. |
| `authorized_targets` | `verification_method` | `VARCHAR(30)` | NO | `'MANUAL_APPROVAL'` | `CHK` | `DNS_TXT`, `HTTP_FILE`, `HEADER_TOKEN`, `MANUAL_APPROVAL`, `LAB_ALLOWLIST`. |
| `authorized_targets` | `authorization_status` | `VARCHAR(20)` | NO | `'PENDING'` | `CHK`, `IDX` | `PENDING`, `AUTHORIZED`, `EXPIRED`, `REVOKED`. |
| `authorized_targets` | `allow_private_ip` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | Default 0 blocks RFC1918/metadata SSRF targets. |
| `authorized_targets` | `max_requests_per_sec` | `SMALLINT UNSIGNED` | NO | `5` | `CHK 1..50` | Enforced scanner rate limit. |
| `authorized_targets` | `authorized_at` | `DATETIME(6)` | YES | `NULL` | `CHK` | Authorization approval timestamp. |
| `authorized_targets` | `expires_at` | `DATETIME(6)` | YES | `NULL` | `CHK (> authorized_at)` | Optional expiry timestamp. |
| `authorized_targets` | `notes` | `TEXT` | YES | `NULL` | — | Written authorization reference / notes. |
| `authorized_targets` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `authorized_targets` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Last update timestamp. |
| `scan_jobs` | `scan_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate scan job identifier. |
| `scan_jobs` | `application_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Application under assessment. |
| `scan_jobs` | `target_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Authorized target allowlist entry used. |
| `scan_jobs` | `triggered_by_user_id` | `BIGINT UNSIGNED` | NO | — | `FK` | User who launched the scan. |
| `scan_jobs` | `scan_profile` | `VARCHAR(30)` | NO | `'STANDARD'` | `CHK` | `PASSIVE`, `SAFE_ACTIVE`, `STANDARD`, `RETEST`, `FULL_ASSESSMENT`. |
| `scan_jobs` | `run_webqila` | `TINYINT(1)` | NO | `1` | `CHK (0,1)` | Execute WebQila engine flag. |
| `scan_jobs` | `run_domtrace` | `TINYINT(1)` | NO | `1` | `CHK (0,1)` | Execute DOMTrace engine flag. |
| `scan_jobs` | `run_intelligence` | `TINYINT(1)` | NO | `1` | `CHK (0,1)` | Execute Intelligence Engine flag. |
| `scan_jobs` | `scan_status` | `VARCHAR(25)` | NO | `'QUEUED'` | `CHK`, `IDX` | `QUEUED`, `RUNNING`, `CANCELLING`, `CANCELLED`, `COMPLETED`, `PARTIAL`, `FAILED`. |
| `scan_jobs` | `progress_percent` | `TINYINT UNSIGNED` | NO | `0` | `CHK 0..100` | Job progress percentage. |
| `scan_jobs` | `max_concurrency` | `TINYINT UNSIGNED` | NO | `4` | `CHK 1..16` | Bounded HTTP worker concurrency. |
| `scan_jobs` | `max_pages` | `INT UNSIGNED` | NO | `100` | `CHK 1..5000` | Crawl page cap per scan. |
| `scan_jobs` | `queued_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | `IDX` | Time job entered queue. |
| `scan_jobs` | `started_at` | `DATETIME(6)` | YES | `NULL` | `CHK` | Actual worker start timestamp. |
| `scan_jobs` | `completed_at` | `DATETIME(6)` | YES | `NULL` | `CHK (>= started_at)` | Completion timestamp. |
| `scan_jobs` | `cancelled_at` | `DATETIME(6)` | YES | `NULL` | — | Cancellation timestamp. |
| `scan_jobs` | `error_summary` | `TEXT` | YES | `NULL` | — | Concise failure message if failed/partial. |
| `scan_jobs` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `scan_jobs` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Last update timestamp. |
| `scan_module_runs` | `module_run_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate module execution identifier. |
| `scan_module_runs` | `scan_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Parent scan job. |
| `scan_module_runs` | `module_name` | `VARCHAR(30)` | NO | — | `UK1`, `CHK` | `WEBQILA`, `DOMTRACE`, or `INTELLIGENCE`. |
| `scan_module_runs` | `module_version` | `VARCHAR(30)` | NO | `'1.0.0'` | — | Semantic version of the engine module. |
| `scan_module_runs` | `run_status` | `VARCHAR(25)` | NO | `'QUEUED'` | `CHK`, `IDX` | `QUEUED`, `RUNNING`, `COMPLETED`, `PARTIAL`, `FAILED`, `CANCELLED`, `SKIPPED`. |
| `scan_module_runs` | `items_discovered` | `INT UNSIGNED` | NO | `0` | — | Telemetry counter for discovered items. |
| `scan_module_runs` | `tests_executed` | `INT UNSIGNED` | NO | `0` | — | Telemetry counter for executed tests. |
| `scan_module_runs` | `findings_emitted` | `INT UNSIGNED` | NO | `0` | — | Telemetry counter for raw findings emitted. |
| `scan_module_runs` | `started_at` | `DATETIME(6)` | YES | `NULL` | `CHK` | Module start timestamp. |
| `scan_module_runs` | `completed_at` | `DATETIME(6)` | YES | `NULL` | `CHK (>= started_at)` | Module completion timestamp. |
| `scan_module_runs` | `duration_ms` | `INT UNSIGNED` | YES | `NULL` | — | Elapsed execution time (ms). |
| `scan_module_runs` | `error_message` | `TEXT` | YES | `NULL` | — | Module-specific error details. |
| `scan_module_runs` | `checkpoint_state` | `JSON` | YES | `NULL` | — | Resumable crawler/worker cursor state. |
| `scan_module_runs` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Record creation timestamp. |
| `scan_module_runs` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Record update timestamp. |
| `web_pages` | `page_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate discovered web page ID. |
| `web_pages` | `application_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Parent application. |
| `web_pages` | `discovered_in_scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Scan that first crawled this page. |
| `web_pages` | `last_seen_scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Most recent scan observing this page. |
| `web_pages` | `url` | `VARCHAR(1024)` | NO | — | — | Canonical page URL. |
| `web_pages` | `url_hash` | `CHAR(64) ascii_bin` | NO | — | `UK1` | SHA-256 hash of canonical URL. |
| `web_pages` | `page_title` | `VARCHAR(255)` | YES | `NULL` | — | Extracted HTML `<title>`. |
| `web_pages` | `http_status` | `SMALLINT UNSIGNED` | YES | `NULL` | `CHK 100..599` | Last observed HTTP status code. |
| `web_pages` | `content_type` | `VARCHAR(120)` | YES | `NULL` | — | Response MIME type. |
| `web_pages` | `content_length` | `INT UNSIGNED` | YES | `NULL` | — | Response body size in bytes. |
| `web_pages` | `crawl_depth` | `SMALLINT UNSIGNED` | NO | `0` | — | BFS crawl distance from base URL. |
| `web_pages` | `discovery_source` | `VARCHAR(30)` | NO | `'CRAWLER'` | `CHK` | `CRAWLER`, `SITEMAP`, `ROBOTS`, `PLAYWRIGHT`, `MANUAL`. |
| `web_pages` | `has_forms` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | Whether page contains HTML `<form>` tags. |
| `web_pages` | `first_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | First discovery timestamp. |
| `web_pages` | `last_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Most recent observation timestamp. |
| `endpoints` | `endpoint_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate endpoint ID. |
| `endpoints` | `application_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `IDX` | Parent application. |
| `endpoints` | `page_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Optional HTML page hosting endpoint. |
| `endpoints` | `discovered_in_scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Discovery scan job. |
| `endpoints` | `last_seen_scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Last seen scan job. |
| `endpoints` | `http_method` | `VARCHAR(10)` | NO | — | `CHK` | `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `HEAD`, `WS`. |
| `endpoints` | `normalized_path` | `VARCHAR(512)` | NO | — | — | Parameterized/normalized route path. |
| `endpoints` | `full_url` | `VARCHAR(1024)` | NO | — | — | Canonical full URL. |
| `endpoints` | `endpoint_hash` | `CHAR(64) ascii_bin` | NO | — | `UK1` | SHA-256 of `http_method + ':' + canonical_url`. |
| `endpoints` | `endpoint_type` | `VARCHAR(25)` | NO | `'WEB_PAGE'` | `CHK`, `IDX` | `WEB_PAGE`, `REST_API`, `GRAPHQL`, `FORM_ACTION`, `STATIC_ASSET`, `WEBSOCKET`, `OTHER`. |
| `endpoints` | `auth_required` | `TINYINT(1)` | YES | `NULL` | `CHK (0,1)` | Whether auth was required (`NULL` = unknown). |
| `endpoints` | `last_http_status` | `SMALLINT UNSIGNED` | YES | `NULL` | `CHK 100..599` | Most recent HTTP status. |
| `endpoints` | `response_content_type` | `VARCHAR(120)` | YES | `NULL` | — | Response Content-Type. |
| `endpoints` | `discovery_source` | `VARCHAR(30)` | NO | `'WEBQILA_CRAWL'` | `CHK` | `WEBQILA_CRAWL`, `ROBOTS_SITEMAP`, `FORM_EXTRACTION`, `DOMTRACE_JS_AST`, `PLAYWRIGHT_NET`, `MANUAL`. |
| `endpoints` | `first_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | First seen timestamp. |
| `endpoints` | `last_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Last seen timestamp. |
| `parameters` | `parameter_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate parameter ID. |
| `parameters` | `endpoint_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Parent endpoint. |
| `parameters` | `param_name` | `VARCHAR(150)` | NO | — | `UK1` | Parameter key name. |
| `parameters` | `param_location` | `VARCHAR(20)` | NO | — | `UK1`, `CHK` | `QUERY`, `BODY_FORM`, `BODY_JSON`, `HEADER`, `COOKIE`, `PATH`, `HASH`. |
| `parameters` | `inferred_data_type` | `VARCHAR(25)` | NO | `'STRING'` | `CHK` | `STRING`, `INTEGER`, `BOOLEAN`, `UUID`, `EMAIL`, `URL`, `FILE`, `JSON`, `UNKNOWN`. |
| `parameters` | `is_sensitive` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | Flags token/password/PII parameters. |
| `parameters` | `is_required` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | Whether endpoint requires parameter. |
| `parameters` | `sample_value_redacted` | `VARCHAR(255)` | YES | `NULL` | — | Sanitized example value (secrets masked). |
| `parameters` | `first_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | First seen timestamp. |
| `parameters` | `last_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Last seen timestamp. |
| `js_assets` | `js_asset_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate JS asset ID. |
| `js_assets` | `application_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `IDX` | Parent application. |
| `js_assets` | `page_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Optional HTML page loading the asset. |
| `js_assets` | `discovered_in_scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Discovery scan job. |
| `js_assets` | `last_seen_scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Last seen scan job. |
| `js_assets` | `asset_url` | `VARCHAR(1024)` | NO | — | — | Canonical URL of script/bundle/source map/manifest. |
| `js_assets` | `url_hash` | `CHAR(64) ascii_bin` | NO | — | `UK1` | SHA-256 of canonical asset URL. |
| `js_assets` | `asset_kind` | `VARCHAR(25)` | NO | `'EXTERNAL_SCRIPT'` | `CHK` | `INLINE_SCRIPT`, `EXTERNAL_SCRIPT`, `BUNDLE`, `SOURCE_MAP`, `PACKAGE_MANIFEST`, `LOCKFILE`, `WORKER`. |
| `js_assets` | `is_third_party` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | External origin script indicator. |
| `js_assets` | `has_source_map` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | Exposed source map indicator. |
| `js_assets` | `source_map_url` | `VARCHAR(1024)` | YES | `NULL` | — | Discovered `.map` URL if present. |
| `js_assets` | `sha256_digest` | `CHAR(64) ascii_bin` | YES | `NULL` | `IDX` | Content digest for deduplication/change tracking. |
| `js_assets` | `byte_size` | `INT UNSIGNED` | YES | `NULL` | — | Script size in bytes. |
| `js_assets` | `sri_integrity` | `VARCHAR(255)` | YES | `NULL` | — | Observed HTML `integrity` attribute. |
| `js_assets` | `ast_parse_status` | `VARCHAR(20)` | NO | `'PENDING'` | `CHK` | `PENDING`, `PARSED`, `PARTIAL`, `FAILED`, `SKIPPED`. |
| `js_assets` | `first_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | First seen timestamp. |
| `js_assets` | `last_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Last seen timestamp. |
| `js_asset_endpoints` | `js_endpoint_ref_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate JS-to-endpoint reference ID. |
| `js_asset_endpoints` | `js_asset_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Frontend JS asset issuing the request. |
| `js_asset_endpoints` | `endpoint_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `IDX` | Backend endpoint referenced in JS AST/runtime. |
| `js_asset_endpoints` | `scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Scan that observed the cross-layer reference. |
| `js_asset_endpoints` | `reference_type` | `VARCHAR(25)` | NO | — | `UK1`, `CHK` | `FETCH`, `AXIOS`, `XHR`, `WEBSOCKET`, `FORM_ACTION`, `LINK_HREF`, `REDIRECT`, `STATIC_URL`. |
| `js_asset_endpoints` | `source_line` | `INT UNSIGNED` | YES | `NULL` | — | JS line number where call was extracted. |
| `js_asset_endpoints` | `source_column` | `INT UNSIGNED` | YES | `NULL` | — | JS column number. |
| `js_asset_endpoints` | `confidence_score` | `DECIMAL(5,2)` | NO | `0.80` | `CHK 0.00..1.00` | Extraction confidence (0.00–1.00). |
| `js_asset_endpoints` | `evidence_snippet` | `VARCHAR(512)` | YES | `NULL` | — | Sanitized call-site code snippet. |
| `js_asset_endpoints` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `vulnerability_advisories` | `advisory_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate advisory catalog ID. |
| `vulnerability_advisories` | `external_advisory_code` | `VARCHAR(80)` | NO | — | `UK` | Official CVE/GHSA/OSV identifier. |
| `vulnerability_advisories` | `ecosystem` | `VARCHAR(30)` | NO | `'npm'` | `CHK`, `IDX` | `npm`, `cdn`, `pypi`, `unknown`. |
| `vulnerability_advisories` | `package_name` | `VARCHAR(180)` | NO | — | `IDX` | Affected package name. |
| `vulnerability_advisories` | `advisory_source` | `VARCHAR(50)` | NO | — | `CHK` | `OSV`, `GHSA`, `NVD`, `NPM_AUDIT`, `MANUAL`. |
| `vulnerability_advisories` | `affected_version_range` | `VARCHAR(150)` | NO | — | — | Vulnerable SemVer range (e.g., `<4.17.21`). |
| `vulnerability_advisories` | `remediation_version` | `VARCHAR(80)` | YES | `NULL` | — | First patched package version. |
| `vulnerability_advisories` | `severity` | `VARCHAR(15)` | NO | — | `CHK`, `IDX` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`. |
| `vulnerability_advisories` | `cvss_base_score` | `DECIMAL(3,1)` | YES | `NULL` | `CHK 0.0..10.0` | Official CVSS score (never invented). |
| `vulnerability_advisories` | `summary` | `VARCHAR(512)` | NO | — | — | Advisory short summary. |
| `vulnerability_advisories` | `published_at` | `DATETIME(6)` | YES | `NULL` | — | Upstream publish timestamp. |
| `vulnerability_advisories` | `cached_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Local advisory cache timestamp. |
| `dependencies` | `dependency_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate detected dependency ID. |
| `dependencies` | `js_asset_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Source manifest/lockfile/bundle. |
| `dependencies` | `ecosystem` | `VARCHAR(30)` | NO | `'npm'` | `UK1`, `CHK` | `npm`, `cdn`, `pypi`, `unknown`. |
| `dependencies` | `package_name` | `VARCHAR(180)` | NO | — | `UK1`, `IDX` | Package identifier. |
| `dependencies` | `detected_version` | `VARCHAR(80)` | NO | — | `UK1` | Observed version string. |
| `dependencies` | `manifest_source` | `VARCHAR(30)` | NO | — | — | Detection method (`package.json`, `lockfile`, `bundle_header`, `cdn_url`). |
| `dependencies` | `is_direct` | `TINYINT(1)` | NO | `1` | `CHK (0,1)` | Direct vs transitive dependency flag. |
| `dependencies` | `first_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | First seen timestamp. |
| `dependencies` | `last_seen_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Last seen timestamp. |
| `dependency_advisories` | `dependency_id` | `BIGINT UNSIGNED` | NO | — | `PK`, `FK` | Matched detected dependency. |
| `dependency_advisories` | `advisory_id` | `BIGINT UNSIGNED` | NO | — | `PK`, `FK`, `IDX` | Matched advisory record. |
| `dependency_advisories` | `match_confidence` | `DECIMAL(5,2)` | NO | `1.00` | `CHK 0.00..1.00` | Version-match confidence. |
| `dependency_advisories` | `match_method` | `VARCHAR(40)` | NO | `'SEMVER_RANGE'` | — | `SEMVER_RANGE`, `EXACT_VERSION`, `HASH_MATCH`. |
| `dependency_advisories` | `matched_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Matching timestamp. |
| `test_cases` | `test_case_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate detector catalog ID. |
| `test_cases` | `detector_code` | `VARCHAR(80)` | NO | — | `UK` | Unique rule ID (e.g., `WS-HDR-001`, `DT-AST-003`). |
| `test_cases` | `scanner_engine` | `VARCHAR(25)` | NO | — | `CHK`, `IDX` | `WEBQILA`, `DOMTRACE`, or `INTELLIGENCE`. |
| `test_cases` | `vulnerability_category` | `VARCHAR(80)` | NO | — | `IDX` | Category (e.g., `SQL_INJECTION`, `DOM_XSS`). |
| `test_cases` | `cwe_id` | `VARCHAR(20)` | YES | `NULL` | — | Optional CWE reference (`CWE-79`). |
| `test_cases` | `owasp_category` | `VARCHAR(60)` | YES | `NULL` | — | Optional OWASP Top 10 mapping. |
| `test_cases` | `test_name` | `VARCHAR(180)` | NO | — | — | Detector display name. |
| `test_cases` | `description` | `TEXT` | NO | — | — | Technical detection methodology description. |
| `test_cases` | `default_severity` | `VARCHAR(15)` | NO | — | `CHK` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`. |
| `test_cases` | `is_active_probe` | `TINYINT(1)` | NO | `0` | `CHK (0,1)` | Whether detector sends active probe payloads. |
| `test_cases` | `is_enabled` | `TINYINT(1)` | NO | `1` | `CHK (0,1)` | Active/disabled detector switch. |
| `test_cases` | `remediation_template` | `TEXT` | NO | — | — | Standard remediation guidance. |
| `test_cases` | `version` | `VARCHAR(20)` | NO | `'1.0.0'` | — | Detector rule version. |
| `test_cases` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `test_cases` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Last update timestamp. |
| `test_executions` | `test_execution_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate execution ID. |
| `test_executions` | `module_run_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Parent scanner module run. |
| `test_executions` | `test_case_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Detector executed. |
| `test_executions` | `endpoint_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK`, `IDX` | Endpoint tested (if applicable). |
| `test_executions` | `js_asset_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK`, `IDX` | JS asset analyzed (if applicable). |
| `test_executions` | `parameter_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Parameter probed (if applicable). |
| `test_executions` | `dependency_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Dependency checked (if applicable). |
| `test_executions` | `execution_status` | `VARCHAR(20)` | NO | — | `CHK`, `IDX` | `PASSED_CLEAN`, `VULNERABLE`, `INCONCLUSIVE`, `SKIPPED`, `ERROR`. |
| `test_executions` | `payload_summary` | `VARCHAR(255)` | YES | `NULL` | — | Safe sanitized probe summary. |
| `test_executions` | `executed_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | `IDX` | Execution timestamp. |
| `test_executions` | `duration_ms` | `INT UNSIGNED` | YES | `NULL` | — | Execution duration in milliseconds. |
| `test_executions` | `error_detail` | `VARCHAR(512)` | YES | `NULL` | — | Error summary if status=`ERROR`. |
| `findings` | `finding_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Canonical deduplicated finding ID. |
| `findings` | `application_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `IDX` | Owning application. |
| `findings` | `test_case_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Classifying detector rule. |
| `findings` | `primary_module_run_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK`, `IDX` | Module run that originally discovered it. |
| `findings` | `fingerprint` | `CHAR(64) ascii_bin` | NO | — | `UK1` | Deterministic SHA-256 deduplication key. |
| `findings` | `title` | `VARCHAR(255)` | NO | — | — | Finding title. |
| `findings` | `description` | `TEXT` | NO | — | — | Detailed technical explanation. |
| `findings` | `severity` | `VARCHAR(15)` | NO | — | `CHK`, `IDX` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`. |
| `findings` | `confidence` | `VARCHAR(15)` | NO | — | `CHK` | `CONFIRMED`, `HIGH`, `MEDIUM`, `LOW`. |
| `findings` | `confidence_score` | `DECIMAL(5,2)` | NO | `0.50` | `CHK 0.00..1.00` | Explainable numeric confidence. |
| `findings` | `risk_score` | `DECIMAL(5,2)` | NO | `0.00` | `CHK 0.00..100.00`, `IDX` | Prioritization score from documented formula. |
| `findings` | `finding_status` | `VARCHAR(25)` | NO | `'OPEN'` | `CHK`, `IDX` | `OPEN`, `TRIAGED`, `IN_REMEDIATION`, `PENDING_RETEST`, `FIXED`, `REOPENED`, `ACCEPTED_RISK`, `FALSE_POSITIVE`. |
| `findings` | `remediation_guidance` | `TEXT` | NO | — | — | Actionable remediation guidance. |
| `findings` | `first_detected_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | `IDX` | Earliest discovery timestamp. |
| `findings` | `last_detected_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | `CHK`, `IDX` | Most recent detection (`>= first_detected_at`). |
| `findings` | `resolved_at` | `DATETIME(6)` | YES | `NULL` | — | Timestamp when marked fixed. |
| `findings` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Last update timestamp. |
| `finding_occurrences` | `occurrence_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate occurrence ID. |
| `finding_occurrences` | `finding_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `IDX` | Canonical finding linked. |
| `finding_occurrences` | `test_execution_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1` | Originating detector execution. |
| `finding_occurrences` | `module_run_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Originating module run. |
| `finding_occurrences` | `is_duplicate` | `TINYINT(1)` | NO | `0` | `CHK (0,1)`, `IDX` | `0` = first sighting, `1` = duplicate sighting. |
| `finding_occurrences` | `raw_severity` | `VARCHAR(15)` | NO | — | `CHK` | Scanner-reported severity before scoring. |
| `finding_occurrences` | `raw_confidence_score` | `DECIMAL(5,2)` | NO | — | `CHK 0.00..1.00` | Scanner-reported confidence before correlation. |
| `finding_occurrences` | `detected_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | `IDX` | Occurrence timestamp. |
| `finding_endpoints` | `finding_id` | `BIGINT UNSIGNED` | NO | — | `PK`, `FK` | Linked finding. |
| `finding_endpoints` | `endpoint_id` | `BIGINT UNSIGNED` | NO | — | `PK`, `FK`, `IDX` | Affected backend/web endpoint. |
| `finding_endpoints` | `parameter_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Specific parameter vector if applicable. |
| `finding_endpoints` | `impact_role` | `VARCHAR(25)` | NO | `'AFFECTED'` | `CHK` | `PRIMARY`, `AFFECTED`, `RELATED_API`, `REDIRECT_TARGET`. |
| `finding_endpoints` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `finding_js_assets` | `finding_id` | `BIGINT UNSIGNED` | NO | — | `PK`, `FK` | Linked finding. |
| `finding_js_assets` | `js_asset_id` | `BIGINT UNSIGNED` | NO | — | `PK`, `FK`, `IDX` | Affected JS asset. |
| `finding_js_assets` | `source_location` | `VARCHAR(120)` | YES | `NULL` | — | Taint/dataflow source line:col (DOMTrace). |
| `finding_js_assets` | `sink_location` | `VARCHAR(120)` | YES | `NULL` | — | Dangerous sink line:col (DOMTrace). |
| `finding_js_assets` | `function_context` | `VARCHAR(180)` | YES | `NULL` | — | Enclosing function/method context. |
| `finding_js_assets` | `impact_role` | `VARCHAR(25)` | NO | `'AFFECTED'` | `CHK` | `PRIMARY`, `AFFECTED`, `SOURCE_SCRIPT`, `SINK_SCRIPT`, `DEPENDENCY_HOST`. |
| `finding_js_assets` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `finding_evidence` | `evidence_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate evidence ID. |
| `finding_evidence` | `finding_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Substantiated finding. |
| `finding_evidence` | `test_execution_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Test execution that captured evidence. |
| `finding_evidence` | `evidence_type` | `VARCHAR(30)` | NO | — | `CHK`, `IDX` | `HTTP_REQUEST`, `HTTP_RESPONSE`, `HTTP_PAIR`, `AST_SNIPPET`, `DATAFLOW_PATH`, `DEPENDENCY_ADVISORY`, `CONSOLE_LOG`, `NETWORK_EVENT`, `HEADER_DIFF`, `SCREENSHOT_REF`. |
| `finding_evidence` | `title` | `VARCHAR(180)` | NO | — | — | Short evidence title. |
| `finding_evidence` | `content_sanitized` | `MEDIUMTEXT` | NO | — | — | Bounded, secret-redacted evidence body. |
| `finding_evidence` | `content_hash` | `CHAR(64) ascii_bin` | NO | — | — | SHA-256 digest of sanitized content. |
| `finding_evidence` | `file_location` | `VARCHAR(512)` | YES | `NULL` | — | Relative file path or URL. |
| `finding_evidence` | `line_number` | `INT UNSIGNED` | YES | `NULL` | — | Evidence line number. |
| `finding_evidence` | `column_number` | `INT UNSIGNED` | YES | `NULL` | — | Evidence column number. |
| `finding_evidence` | `metadata_json` | `JSON` | YES | `NULL` | — | Structured metadata tags. |
| `finding_evidence` | `captured_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Capture timestamp. |
| `finding_relationships` | `relationship_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate relationship edge ID. |
| `finding_relationships` | `source_finding_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `TRG` | Source finding (`<> target_finding_id` via trigger). |
| `finding_relationships` | `target_finding_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `UK1`, `IDX`, `TRG` | Target finding (`<> source_finding_id` via trigger). |
| `finding_relationships` | `relationship_type` | `VARCHAR(35)` | NO | — | `UK1`, `CHK`, `IDX` | `CROSS_LAYER_CORRELATED`, `DUPLICATE_OF`, `SAME_ROOT_CAUSE`, `AMPLIFIES_RISK`, `SHARED_ENDPOINT`, `SHARED_JS_ASSET`, `CHAINED_EXPLOIT_PATH`. |
| `finding_relationships` | `confidence_score` | `DECIMAL(5,2)` | NO | `0.70` | `CHK 0.00..1.00` | Explainable correlation confidence. |
| `finding_relationships` | `correlation_rule` | `VARCHAR(80)` | NO | — | — | Deterministic rule identifier. |
| `finding_relationships` | `rationale` | `TEXT` | NO | — | — | Human-readable evidence-based explanation. |
| `finding_relationships` | `supporting_evidence` | `JSON` | YES | `NULL` | — | Shared IDs/snippets justifying edge. |
| `finding_relationships` | `created_in_scan_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Scan run that computed correlation. |
| `finding_relationships` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `remediation_tasks` | `task_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate remediation task ID. |
| `remediation_tasks` | `finding_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Finding being remediated. |
| `remediation_tasks` | `assigned_to_user_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK`, `IDX` | Assigned engineer. |
| `remediation_tasks` | `created_by_user_id` | `BIGINT UNSIGNED` | NO | — | `FK` | Analyst creating task. |
| `remediation_tasks` | `title` | `VARCHAR(200)` | NO | — | — | Task title. |
| `remediation_tasks` | `description` | `TEXT` | NO | — | — | Remediation steps and acceptance criteria. |
| `remediation_tasks` | `priority` | `VARCHAR(15)` | NO | `'MEDIUM'` | `CHK`, `IDX` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. |
| `remediation_tasks` | `task_status` | `VARCHAR(25)` | NO | `'OPEN'` | `CHK`, `IDX` | `OPEN`, `IN_PROGRESS`, `READY_FOR_RETEST`, `VERIFIED_FIXED`, `BLOCKED`, `CANCELLED`. |
| `remediation_tasks` | `due_date` | `DATE` | YES | `NULL` | `IDX` | Remediation SLA deadline. |
| `remediation_tasks` | `completed_at` | `DATETIME(6)` | YES | `NULL` | — | Completion timestamp. |
| `remediation_tasks` | `resolution_notes` | `TEXT` | YES | `NULL` | — | Fix commit/PR notes. |
| `remediation_tasks` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | — | Creation timestamp. |
| `remediation_tasks` | `updated_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6) ON UPDATE` | — | Last update timestamp. |
| `retest_results` | `retest_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Surrogate retest result ID. |
| `retest_results` | `finding_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Retested finding. |
| `retest_results` | `remediation_task_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK`, `IDX` | Associated remediation task if any. |
| `retest_results` | `retest_scan_id` | `BIGINT UNSIGNED` | NO | — | `FK`, `IDX` | Scan job executing the retest. |
| `retest_results` | `test_execution_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK` | Specific detector re-execution. |
| `retest_results` | `requested_by_user_id` | `BIGINT UNSIGNED` | NO | — | `FK` | User requesting retest. |
| `retest_results` | `retest_outcome` | `VARCHAR(25)` | NO | — | `CHK`, `IDX` | `FIXED`, `STILL_VULNERABLE`, `PARTIALLY_FIXED`, `INCONCLUSIVE`, `ERROR`. |
| `retest_results` | `previous_finding_status` | `VARCHAR(25)` | NO | — | `CHK` | Finding status before retest. |
| `retest_results` | `new_finding_status` | `VARCHAR(25)` | NO | — | `CHK` | Finding status after retest. |
| `retest_results` | `evidence_comparison_notes` | `TEXT` | YES | `NULL` | — | Comparison vs prior evidence. |
| `retest_results` | `retested_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | `IDX` | Retest timestamp. |
| `audit_logs` | `audit_log_id` | `BIGINT UNSIGNED` | NO | `AUTO_INCREMENT` | `PK` | Immutable audit event ID. |
| `audit_logs` | `organization_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK`, `IDX` | Tenant scope (NULL for platform-level events). |
| `audit_logs` | `actor_user_id` | `BIGINT UNSIGNED` | YES | `NULL` | `FK`, `IDX` | Actor user (NULL for unauthenticated/system events). |
| `audit_logs` | `action_type` | `VARCHAR(60)` | NO | — | `IDX` | Event code (e.g. `TARGET_AUTHORIZED`). |
| `audit_logs` | `entity_type` | `VARCHAR(50)` | NO | — | `IDX` | Affected table/resource name. |
| `audit_logs` | `entity_id` | `BIGINT UNSIGNED` | YES | `NULL` | — | Affected record PK. |
| `audit_logs` | `outcome` | `VARCHAR(15)` | NO | `'SUCCESS'` | `CHK` | `SUCCESS`, `DENIED`, `FAILURE`. |
| `audit_logs` | `source_ip` | `VARCHAR(45)` | YES | `NULL` | — | Client IPv4/IPv6 address. |
| `audit_logs` | `user_agent` | `VARCHAR(255)` | YES | `NULL` | — | Sanitized HTTP User-Agent. |
| `audit_logs` | `details_json` | `JSON` | YES | `NULL` | — | Sanitized metadata/diff (no secrets). |
| `audit_logs` | `created_at` | `DATETIME(6)` | NO | `CURRENT_TIMESTAMP(6)` | `IDX` | Immutable event timestamp. |
