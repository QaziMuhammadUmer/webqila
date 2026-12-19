-- =============================================================================
-- WebQila — System Reference Data (MySQL HeatWave 8.0 / 8.4)
-- Contains ONLY required RBAC role definitions, detector catalog, and default
-- system settings. Contains ZERO demo users, organizations, targets, scans,
-- vulnerabilities, evidence, remediation tasks, or audit logs.
-- =============================================================================

USE `webqila`;

INSERT IGNORE INTO `user_roles` (
  `role_code`, `role_name`, `can_manage_org`, `can_authorize_targets`,
  `can_launch_scans`, `can_manage_vulns`, `can_view_audit_logs`
) VALUES
  ('ADMIN',            'Administrator',    1, 1, 1, 1, 1),
  ('SECURITY_ANALYST', 'Security Analyst', 0, 1, 1, 1, 1),
  ('DEVELOPER',        'Developer',        0, 0, 0, 1, 0),
  ('AUDITOR',          'Auditor',          0, 0, 0, 0, 1),
  ('VIEWER',           'Viewer',           0, 0, 0, 0, 0);

INSERT IGNORE INTO `scan_tests` (`detector_code`, `category`, `test_name`, `default_severity`, `remediation_template`) VALUES
  ('WS-SQLI-001', 'SQL_INJECTION',            'SQL Error Signature Detection',    'CRITICAL', 'Use parameterized queries and suppress raw database error output.'),
  ('WS-XSS-001',  'XSS',                      'Reflected XSS Canary Check',       'HIGH',     'Apply context-aware HTML escaping and strict Content-Security-Policy.'),
  ('WS-AUTH-001', 'AUTH_WEAKNESS',            'Authentication Hardening Audit',   'HIGH',     'Serve auth strictly over HTTPS with Cache-Control: no-store.'),
  ('WS-AC-001',   'ACCESS_CONTROL_IDOR',      'Access Control & IDOR Indicator',  'HIGH',     'Verify session auth and object ownership server-side on every endpoint.'),
  ('WS-CSRF-001', 'CSRF',                     'Anti-CSRF Form Token Audit',       'MEDIUM',   'Include per-session CSRF tokens and SameSite=Lax/Strict cookies.'),
  ('WS-HDR-001',  'SECURITY_HEADERS_COOKIES', 'Missing Security Headers',         'MEDIUM',   'Configure CSP, HSTS, X-Content-Type-Options, and X-Frame-Options.'),
  ('WS-CKI-001',  'SECURITY_HEADERS_COOKIES', 'Insecure Cookie Attributes',       'MEDIUM',   'Set Secure, HttpOnly, and SameSite flags on session cookies.'),
  ('WS-CORS-001', 'SECURITY_HEADERS_COOKIES', 'Permissive CORS Policy',           'HIGH',     'Validate Origin against an explicit allowlist; avoid wildcard + credentials.'),
  ('WS-PATH-001', 'PATH_TRAVERSAL',           'Directory & Path Traversal Check', 'CRITICAL', 'Disable directory indexing and canonicalize paths against an allowlisted root.'),
  ('WS-UPL-001',  'FILE_UPLOAD',              'File Upload Control Review',       'MEDIUM',   'Restrict extensions, validate MIME magic bytes, and store outside web root.'),
  ('WS-INFO-001', 'INFO_DISCLOSURE',          'Banner & Debug Leak Detection',    'LOW',      'Suppress version headers and disable debug trace output in production.'),
  ('WS-API-001',  'INFO_DISCLOSURE',          'GraphQL Introspection Check',      'MEDIUM',   'Disable GraphQL introspection in production and enforce field-level auth.'),
  ('WS-API-002',  'ACCESS_CONTROL_IDOR',      'API Excessive Data Exposure',      'HIGH',     'Use explicit response DTO allowlists to exclude secrets and sensitive fields.'),
  ('WS-TLS-001',  'SECURITY_HEADERS_COOKIES', 'TLS & HSTS Hardening Audit',       'HIGH',     'Disable TLS 1.0/1.1 and set HSTS max-age to at least 180 days.'),
  ('WS-CFG-001',  'INFO_DISCLOSURE',          'Exposed Configuration Signature',  'CRITICAL', 'Block public access to dotfiles, backups, and diagnostic pages.'),
  ('WS-INJ-002',  'SQL_INJECTION',            'Template/NoSQL/LDAP Error Indicator', 'HIGH',  'Use safe parameterized APIs and suppress backend parser errors.'),
  ('WS-DOM-001',  'XSS',                      'DOM XSS Source/Sink Indicator',    'MEDIUM',   'Replace unsafe DOM sinks with textContent or strict sanitization.');

INSERT IGNORE INTO `system_settings` (`setting_key`, `setting_value`, `description`) VALUES
  ('max_requests_per_sec',         CAST('5' AS JSON),     'Global maximum requests per second allowed per target scan.'),
  ('max_pages_per_scan',           CAST('100' AS JSON),   'Default maximum pages crawled per scan job.'),
  ('allow_private_lab_targets',    CAST('false' AS JSON), 'Permit private RFC1918 lab targets outside production.'),
  ('require_target_authorization', CAST('true' AS JSON),  'Block scans unless target authorization_status is AUTHORIZED.'),
  ('registration_enabled',         CAST('true' AS JSON),  'Allow self-service Viewer account registration.'),
  ('audit_retention_days',         CAST('90' AS JSON),    'Number of days to retain audit log entries.'),
  ('session_timeout_minutes',      CAST('60' AS JSON),    'Access token lifetime in minutes.');
