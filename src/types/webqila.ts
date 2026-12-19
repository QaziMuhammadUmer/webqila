export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type ScanEngine = 'webqila' | 'zap' | 'nuclei' | 'combined';
export type VerificationStatus = 'CONFIRMED' | 'SUSPECTED' | 'INFO';

export interface ScannerEngineStatus {
  engine: Exclude<ScanEngine, 'combined'>;
  name: string;
  available: boolean;
  status: 'AVAILABLE' | 'UNAVAILABLE';
  license: string;
  details: string;
}

export type VulnStatus =
  | 'OPEN'
  | 'IN_PROGRESS'
  | 'PENDING_RETEST'
  | 'FIXED'
  | 'REOPENED'
  | 'ACCEPTED_RISK'
  | 'FALSE_POSITIVE';

export type CheckCategory =
  | 'SQL_INJECTION'
  | 'XSS'
  | 'AUTH_WEAKNESS'
  | 'ACCESS_CONTROL_IDOR'
  | 'CSRF'
  | 'SECURITY_HEADERS_COOKIES'
  | 'PATH_TRAVERSAL'
  | 'FILE_UPLOAD'
  | 'INFO_DISCLOSURE';

export type NavPage =
  | 'dashboard'
  | 'targets'
  | 'new-scan'
  | 'scan-history'
  | 'vulnerabilities'
  | 'reports'
  | 'settings';

export const CHECK_CATEGORIES: { id: CheckCategory; label: string; description: string; detector: string }[] = [
  { id: 'SQL_INJECTION', label: 'SQL Injection', description: 'Raw SQL syntax error signature detection', detector: 'WS-SQLI-001' },
  { id: 'XSS', label: 'Cross-Site Scripting (XSS)', description: 'Safe unencoded HTML canary reflection check', detector: 'WS-XSS-001' },
  { id: 'AUTH_WEAKNESS', label: 'Authentication Weaknesses', description: 'Plaintext login, HTTP Basic auth, cache headers', detector: 'WS-AUTH-001' },
  { id: 'ACCESS_CONTROL_IDOR', label: 'Broken Access Control & IDOR', description: 'Unauthenticated 200 OK & baseline pair check', detector: 'WS-AC-001' },
  { id: 'CSRF', label: 'CSRF', description: 'POST forms missing anti-CSRF token input', detector: 'WS-CSRF-001' },
  { id: 'SECURITY_HEADERS_COOKIES', label: 'Security Headers & Cookies', description: 'CSP, HSTS, cookie flags & credentialed CORS', detector: 'WS-HDR-001' },
  { id: 'PATH_TRAVERSAL', label: 'Directory & Path Traversal', description: 'Directory listing & system file indicators', detector: 'WS-PATH-001' },
  { id: 'FILE_UPLOAD', label: 'File Upload Security', description: 'Missing accept filter & executable extensions', detector: 'WS-UPL-001' },
  { id: 'INFO_DISCLOSURE', label: 'Information Disclosure', description: 'Version banners, debug traces & secret patterns', detector: 'WS-INFO-001' },
];

export const CATEGORY_LABEL: Record<CheckCategory, string> = CHECK_CATEGORIES.reduce(
  (acc, item) => ({ ...acc, [item.id]: item.label }),
  {} as Record<CheckCategory, string>,
);

export interface Organization {
  organization_id: number;
  organization_name: string;
  slug: string;
}

export interface TargetRecord {
  target_id: number;
  organization_id: number;
  target_name: string;
  base_url: string;
  normalized_host: string;
  port: number;
  protocol: 'HTTP' | 'HTTPS';
  environment: 'LAB' | 'DEVELOPMENT' | 'STAGING' | 'PRODUCTION';
  scope_pattern: string;
  verification_method: 'DNS_TXT' | 'HTTP_FILE' | 'HEADER_TOKEN' | 'MANUAL_APPROVAL' | 'LAB_ALLOWLIST';
  authorization_status: 'PENDING' | 'AUTHORIZED' | 'EXPIRED' | 'REVOKED';
  max_requests_per_sec: number;
  allow_private_ip: boolean;
  authorized_at: string | null;
}

export interface ScanRecord {
  scan_id: number;
  target_id: number;
  target_name: string;
  scan_profile: 'PASSIVE' | 'SAFE_ACTIVE' | 'STANDARD' | 'RETEST' | 'FULL';
  enabled_checks: CheckCategory[];
  scan_status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';
  progress_percent: number;
  endpoints_discovered: number;
  vulns_found: number;
  is_demo_result: boolean;
  queued_at: string;
  duration_seconds: number | null;
}

export interface EvidenceItem {
  evidence_id: number;
  evidence_type: string;
  title: string;
  content_sanitized: string;
}

export interface VulnerabilityRecord {
  vulnerability_id: number;
  target_id: number;
  target_name: string;
  detector_code: string;
  category: CheckCategory;
  cwe?: string;
  owasp_category?: string;
  verification_status?: VerificationStatus;
  detection_engine?: string;
  title: string;
  description: string;
  severity: Severity;
  confidence_score: number;
  status: VulnStatus;
  occurrence_count: number;
  endpoint: string;
  remediation_guidance: string;
  first_detected_at: string;
  last_detected_at: string;
  evidence: EvidenceItem[];
}

export interface RemediationTaskRecord {
  task_id: number;
  vulnerability_id: number;
  title: string;
  priority: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  task_status: 'OPEN' | 'IN_PROGRESS' | 'READY_FOR_RETEST' | 'VERIFIED_FIXED';
  due_date: string;
}

export interface AuditLogRecord {
  audit_log_id: number;
  actor_name: string;
  action_type: string;
  entity_type: string;
  outcome: 'SUCCESS' | 'DENIED' | 'FAILURE';
  created_at: string;
}

export type RoleCode = 'ADMIN' | 'SECURITY_ANALYST' | 'DEVELOPER' | 'AUDITOR' | 'VIEWER';
export type AccountStatus = 'ACTIVE' | 'SUSPENDED' | 'DEACTIVATED';

export type AdminNavPage =
  | 'admin-dashboard'
  | 'admin-users'
  | 'admin-targets'
  | 'admin-scans'
  | 'admin-vulnerabilities'
  | 'admin-reports'
  | 'admin-scanner-config'
  | 'admin-audit-logs'
  | 'admin-system-settings';

export interface AdminDashboardData {
  users: {
    total: number;
    active: number;
    suspended: number;
    deactivated: number;
    admins: number;
  };
  targets: {
    total: number;
    authorized: number;
    pending: number;
    revoked: number;
  };
  scans: {
    total: number;
    queued: number;
    running: number;
    completed: number;
    failed: number;
  };
  vulnerabilities: {
    total: number;
    open: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  recent_audit_logs: AuditLogRecord[];
}

export interface AdminUserRecord {
  user_id: number;
  full_name: string;
  email: string;
  role_code: RoleCode;
  organization_id: number | null;
  account_status: AccountStatus;
  is_platform_admin: boolean;
  target_count: number;
  scan_count: number;
  last_login_at: string | null;
  created_at: string;
}

export interface AdminTargetRecord extends TargetRecord {
  owner_user_id: number;
  owner_name: string;
  owner_email: string;
}

export interface AdminScanRecord {
  scan_id: number;
  target_id: number;
  target_name: string;
  triggered_by: string;
  scan_profile: ScanRecord['scan_profile'];
  enabled_checks: CheckCategory[];
  scan_status: ScanRecord['scan_status'];
  progress_percent: number;
  vulns_found: number;
  is_demo_result: boolean;
  queued_at: string;
  duration_seconds: number | null;
}

export interface AdminVulnRecord {
  vulnerability_id: number;
  target_name: string;
  owner_name: string;
  detector_code: string;
  category: CheckCategory;
  title: string;
  severity: Severity;
  status: VulnStatus;
  endpoint: string;
  last_detected_at: string;
}

export interface ScannerModuleRecord {
  test_id: number;
  detector_code: string;
  category: CheckCategory;
  test_name: string;
  default_severity: Severity;
  is_enabled: boolean;
}

export interface AdminAuditLogRecord extends AuditLogRecord {
  entity_id: number | null;
  source_ip: string;
  details: Record<string, unknown> | null;
}

export interface AdminSettingsEntry {
  setting_key: string;
  setting_value: number | boolean | string;
  description: string | null;
  updated_at: string;
}

export interface AdminSettingsResponse {
  runtime: {
    env: string;
    is_production: boolean;
    allow_private_lab_targets_env: boolean;
  };
  settings: AdminSettingsEntry[];
}

