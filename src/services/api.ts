import type {
  AccountStatus,
  AdminAuditLogRecord,
  AdminDashboardData,
  AdminScanRecord,
  AdminSettingsResponse,
  AdminTargetRecord,
  AdminUserRecord,
  AdminVulnRecord,
  AuditLogRecord,
  CheckCategory,
  Organization,
  RemediationTaskRecord,
  RoleCode,
  ScanEngine,
  ScanRecord,
  ScannerEngineStatus,
  ScannerModuleRecord,
  Severity,
  TargetRecord,
  VulnerabilityRecord,
  VulnStatus,
} from '../types/webqila';

// Token is kept strictly in memory — never written to localStorage or sessionStorage.
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null) {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

export function getDefaultApiBaseUrl(): string {
  const configured =
    import.meta.env.VITE_WEBQILA_API_BASE_URL ||
    import.meta.env.VITE_WEBSENTRY_API_BASE_URL;
  return typeof configured === 'string' && configured.trim()
    ? configured.trim().replace(/\/+$/, '')
    : 'http://localhost:8000/api/v1';
}

export interface AuthMeResponse {
  user_id: number;
  email: string;
  full_name: string;
  account_status?: AccountStatus;
  is_platform_admin: boolean;
  memberships: {
    organization_id: number;
    role_code: string;
    permissions: Record<string, boolean>;
  }[];
}

export interface ReportApiResponse {
  report: string;
  row_count: number;
  rows: Record<string, string | number | null>[];
}

export interface DashboardStatsResponse {
  total_targets: number;
  authorized_targets: number;
  total_scans: number;
  completed_scans: number;
  running_scans: number;
  open_vulnerabilities: number;
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
}

export const REPORT_KEY_BY_ID: Record<number, string> = {
  1: 'scans-per-target',
  2: 'vulns-by-severity',
  3: 'vulns-by-category',
  4: 'critical-high-open',
  5: 'top-endpoints',
  6: 'unscanned-targets',
  7: 'open-remediation',
  8: 'avg-scan-duration',
  9: 'fixed-vs-unresolved',
  10: 'monthly-scans',
};

async function apiFetch<T>(
  baseUrl: string,
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  };
  if (inMemoryToken) {
    headers.Authorization = `Bearer ${inMemoryToken}`;
  }
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const response = await fetch(`${cleanBase}${path}`, {
    ...options,
    headers,
  });
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (body && typeof body.detail === 'string') {
        detail = body.detail;
      }
    } catch {
      // Keep status message
    }
    throw new Error(detail);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export const webqilaApi = {
  login: async (baseUrl: string, email: string, password: string) => {
    const res = await apiFetch<{ access_token: string; expires_in: number }>(baseUrl, '/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    setAuthToken(res.access_token);
    return res;
  },
  register: async (baseUrl: string, full_name: string, email: string, password: string) => {
    const res = await apiFetch<{ access_token: string; expires_in: number }>(baseUrl, '/auth/register', {
      method: 'POST',
      body: JSON.stringify({ full_name, email, password }),
    });
    setAuthToken(res.access_token);
    return res;
  },
  me: (baseUrl: string) => apiFetch<AuthMeResponse>(baseUrl, '/auth/me'),
  getDashboardStats: (baseUrl: string) =>
    apiFetch<DashboardStatsResponse>(baseUrl, '/dashboard/stats'),
  listOrganizations: (baseUrl: string) => apiFetch<Organization[]>(baseUrl, '/organizations'),
  listTargets: (baseUrl: string) => apiFetch<TargetRecord[]>(baseUrl, '/targets'),
  createTarget: (
    baseUrl: string,
    payload: {
      organization_id: number;
      target_name: string;
      base_url: string;
      allow_private_ip: boolean;
      environment: TargetRecord['environment'];
      scope_pattern?: string;
      max_requests_per_sec?: number;
    },
  ) =>
    apiFetch<{ target_id: number; authorization_status: string; normalized_host: string }>(
      baseUrl,
      '/targets',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  updateTargetAuthorization: (
    baseUrl: string,
    targetId: number,
    authorization_status: 'AUTHORIZED' | 'REVOKED' | 'EXPIRED',
  ) =>
    apiFetch<{ target_id: number; authorization_status: string }>(
      baseUrl,
      `/targets/${targetId}/authorization`,
      { method: 'PATCH', body: JSON.stringify({ authorization_status }) },
    ),
  deleteTarget: (baseUrl: string, targetId: number) =>
    apiFetch<void>(baseUrl, `/targets/${targetId}`, { method: 'DELETE' }),
  listScannerEngines: (baseUrl: string) =>
    apiFetch<ScannerEngineStatus[]>(baseUrl, '/scanner/engines'),
  listScans: (baseUrl: string) => apiFetch<ScanRecord[]>(baseUrl, '/scans'),
  launchScan: (
    baseUrl: string,
    payload: {
      target_id: number;
      scan_profile: ScanRecord['scan_profile'];
      engine?: ScanEngine;
      enabled_checks: CheckCategory[];
      max_pages?: number;
      max_depth?: number;
      timeout_sec?: number;
      auth_bearer_token?: string;
      auth_cookie_header?: string;
    },
  ) =>
    apiFetch<{ scan_id: number; scan_status: string; engine?: ScanEngine }>(baseUrl, '/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  cancelScan: (baseUrl: string, scanId: number) =>
    apiFetch<{ scan_id: number; scan_status: string }>(baseUrl, `/scans/${scanId}/cancel`, {
      method: 'POST',
    }),
  listVulnerabilities: (baseUrl: string) =>
    apiFetch<VulnerabilityRecord[]>(baseUrl, '/vulnerabilities'),
  updateVulnerabilityStatus: (baseUrl: string, vulnId: number, status: VulnStatus) =>
    apiFetch<{ vulnerability_id: number; previous_status: string; status: string }>(
      baseUrl,
      `/vulnerabilities/${vulnId}/status`,
      { method: 'PATCH', body: JSON.stringify({ status }) },
    ),
  listRemediation: (baseUrl: string) => apiFetch<RemediationTaskRecord[]>(baseUrl, '/remediation'),
  createRemediation: (
    baseUrl: string,
    payload: {
      vulnerability_id: number;
      title: string;
      priority: RemediationTaskRecord['priority'];
      due_date?: string;
    },
  ) =>
    apiFetch<{ task_id: number; task_status: string }>(baseUrl, '/remediation', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  recordRetest: (
    baseUrl: string,
    vulnId: number,
    payload: { task_id: number | null; outcome: 'FIXED' | 'STILL_VULNERABLE'; notes?: string },
  ) =>
    apiFetch<{ vulnerability_id: number; outcome: string }>(
      baseUrl,
      `/vulnerabilities/${vulnId}/retest`,
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  listAuditLogs: (baseUrl: string) => apiFetch<AuditLogRecord[]>(baseUrl, '/audit-logs'),
  runReport: (baseUrl: string, reportKey: string) =>
    apiFetch<ReportApiResponse>(baseUrl, `/reports/${reportKey}`),
};

export const adminApi = {
  dashboard: (baseUrl: string) => apiFetch<AdminDashboardData>(baseUrl, '/admin/dashboard'),
  listUsers: (baseUrl: string) => apiFetch<AdminUserRecord[]>(baseUrl, '/admin/users'),
  createUser: (
    baseUrl: string,
    payload: {
      full_name: string;
      email: string;
      password: string;
      organization_id: number;
      role_code: RoleCode;
      is_platform_admin: boolean;
    },
  ) =>
    apiFetch<{ user_id: number; email: string; role_code: RoleCode }>(baseUrl, '/admin/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateUser: (
    baseUrl: string,
    userId: number,
    payload: {
      full_name?: string;
      role_code?: RoleCode;
      account_status?: AccountStatus;
      is_platform_admin?: boolean;
    },
  ) =>
    apiFetch<{ user_id: number; updated: Record<string, unknown> }>(
      baseUrl,
      `/admin/users/${userId}`,
      { method: 'PATCH', body: JSON.stringify(payload) },
    ),
  listTargets: (baseUrl: string) => apiFetch<AdminTargetRecord[]>(baseUrl, '/admin/targets'),
  updateTargetAuth: (
    baseUrl: string,
    targetId: number,
    authorization_status: 'AUTHORIZED' | 'REVOKED' | 'EXPIRED',
  ) =>
    apiFetch<{ target_id: number; authorization_status: string }>(
      baseUrl,
      `/admin/targets/${targetId}/authorization`,
      { method: 'PATCH', body: JSON.stringify({ authorization_status }) },
    ),
  listScans: (baseUrl: string) => apiFetch<AdminScanRecord[]>(baseUrl, '/admin/scans'),
  cancelScan: (baseUrl: string, scanId: number) =>
    apiFetch<{ scan_id: number; scan_status: string }>(baseUrl, `/admin/scans/${scanId}/cancel`, {
      method: 'POST',
    }),
  listVulnerabilities: (baseUrl: string, severity?: string) => {
    const query = severity && severity !== 'ALL' ? `?severity=${encodeURIComponent(severity)}` : '';
    return apiFetch<AdminVulnRecord[]>(baseUrl, `/admin/vulnerabilities${query}`);
  },
  updateVulnStatus: (baseUrl: string, vulnerabilityId: number, status: VulnStatus) =>
    apiFetch<{ vulnerability_id: number; status: string }>(
      baseUrl,
      `/admin/vulnerabilities/${vulnerabilityId}/status`,
      { method: 'PATCH', body: JSON.stringify({ status }) },
    ),
  runReport: (baseUrl: string, reportKey: string) =>
    apiFetch<ReportApiResponse>(baseUrl, `/admin/reports/${reportKey}`),
  getScannerConfig: (baseUrl: string) =>
    apiFetch<ScannerModuleRecord[]>(baseUrl, '/admin/scanner-config'),
  updateScannerModule: (
    baseUrl: string,
    testId: number,
    payload: { is_enabled?: boolean; default_severity?: Severity },
  ) =>
    apiFetch<{ test_id: number; detector_code: string; updated: Record<string, unknown> }>(
      baseUrl,
      `/admin/scanner-config/${testId}`,
      { method: 'PATCH', body: JSON.stringify(payload) },
    ),
  listAuditLogs: (baseUrl: string, outcome?: string) => {
    const query = outcome && outcome !== 'ALL' ? `?outcome=${encodeURIComponent(outcome)}` : '';
    return apiFetch<AdminAuditLogRecord[]>(baseUrl, `/admin/audit-logs${query}`);
  },
  getSettings: (baseUrl: string) => apiFetch<AdminSettingsResponse>(baseUrl, '/admin/settings'),
  updateSettings: (
    baseUrl: string,
    payload: Partial<{
      max_requests_per_sec: number;
      max_pages_per_scan: number;
      allow_private_lab_targets: boolean;
      require_target_authorization: boolean;
      registration_enabled: boolean;
      audit_retention_days: number;
      session_timeout_minutes: number;
    }>,
  ) =>
    apiFetch<{ updated: Record<string, unknown> }>(baseUrl, '/admin/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
};

