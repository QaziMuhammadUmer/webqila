import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  BarChart3,
  FileText,
  LayoutDashboard,
  Menu,
  RefreshCw,
  Settings,
  ShieldAlert,
  Sliders,
  Target,
  Users,
  X,
} from 'lucide-react';
import {
  adminApi,
  REPORT_KEY_BY_ID,
  type AuthMeResponse,
  type ReportApiResponse,
} from '../services/api';
import {
  CATEGORY_LABEL,
  type AccountStatus,
  type AdminAuditLogRecord,
  type AdminDashboardData,
  type AdminNavPage,
  type AdminScanRecord,
  type AdminSettingsResponse,
  type AdminTargetRecord,
  type AdminUserRecord,
  type AdminVulnRecord,
  type Organization,
  type RoleCode,
  type ScannerModuleRecord,
  type Severity,
  type VulnStatus,
} from '../types/webqila';
import { WebQilaLogo } from './WebQilaLogo';

interface AdminPanelProps {
  apiBaseUrl: string;
  currentUser: AuthMeResponse;
  organizations: Organization[];
  initialPage?: AdminNavPage;
  onPageChange?: (next: AdminNavPage) => void;
  onBackToUser: () => void;
}

const ADMIN_NAV_ITEMS: { id: AdminNavPage; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'admin-dashboard', label: 'Admin Dashboard', icon: LayoutDashboard },
  { id: 'admin-users', label: 'User Management', icon: Users },
  { id: 'admin-targets', label: 'Target Management', icon: Target },
  { id: 'admin-scans', label: 'Scan Management', icon: Activity },
  { id: 'admin-vulnerabilities', label: 'Vulnerability Overview', icon: ShieldAlert },
  { id: 'admin-reports', label: 'Reports', icon: BarChart3 },
  { id: 'admin-scanner-config', label: 'Scanner Configuration', icon: Sliders },
  { id: 'admin-audit-logs', label: 'Audit Logs', icon: FileText },
  { id: 'admin-system-settings', label: 'System Settings', icon: Settings },
];

const ADMIN_REPORT_CATALOG: { id: number; title: string; key: string }[] = [
  { id: 1, title: 'Total scans per target', key: REPORT_KEY_BY_ID[1] },
  { id: 2, title: 'Vulnerabilities by severity', key: REPORT_KEY_BY_ID[2] },
  { id: 3, title: 'Vulnerabilities by category', key: REPORT_KEY_BY_ID[3] },
  { id: 4, title: 'Critical & High open vulnerabilities', key: REPORT_KEY_BY_ID[4] },
  { id: 5, title: 'Most vulnerable endpoints', key: REPORT_KEY_BY_ID[5] },
  { id: 6, title: 'Authorized targets without completed scans', key: REPORT_KEY_BY_ID[6] },
  { id: 7, title: 'Open remediation tasks', key: REPORT_KEY_BY_ID[7] },
  { id: 8, title: 'Average scan duration by profile', key: REPORT_KEY_BY_ID[8] },
  { id: 9, title: 'Fixed vs unresolved vulnerabilities by target', key: REPORT_KEY_BY_ID[9] },
  { id: 10, title: 'Monthly scan activity', key: REPORT_KEY_BY_ID[10] },
];

const ROLE_OPTIONS: RoleCode[] = ['ADMIN', 'SECURITY_ANALYST', 'DEVELOPER', 'AUDITOR', 'VIEWER'];
const SEVERITY_OPTIONS: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const VULN_STATUS_OPTIONS: VulnStatus[] = [
  'OPEN',
  'IN_PROGRESS',
  'PENDING_RETEST',
  'FIXED',
  'REOPENED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
];

function severityClass(sev: Severity): string {
  switch (sev) {
    case 'CRITICAL':
      return 'text-red-400';
    case 'HIGH':
      return 'text-orange-400';
    case 'MEDIUM':
      return 'text-[#FACC15]';
    case 'LOW':
      return 'text-[#D4D4D4]';
    default:
      return 'text-[#8F8F8F]';
  }
}

function accountStatusClass(status: AccountStatus): string {
  if (status === 'ACTIVE') return 'text-emerald-400';
  if (status === 'SUSPENDED') return 'text-[#FACC15]';
  return 'text-red-400';
}

export function AdminPanel({
  apiBaseUrl,
  currentUser,
  organizations,
  initialPage = 'admin-dashboard',
  onPageChange,
  onBackToUser,
}: AdminPanelProps) {
  const [page, setPage] = useState<AdminNavPage>(initialPage);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<{ text: string; tone: 'info' | 'error' } | null>(null);

  // Live backend state — retrieved directly from /api/v1/admin/*
  const [dashboard, setDashboard] = useState<AdminDashboardData | null>(null);
  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [targets, setTargets] = useState<AdminTargetRecord[]>([]);
  const [scans, setScans] = useState<AdminScanRecord[]>([]);
  const [vulns, setVulns] = useState<AdminVulnRecord[]>([]);
  const [vulnSeverityFilter, setVulnSeverityFilter] = useState<string>('ALL');
  const [scannerModules, setScannerModules] = useState<ScannerModuleRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLogRecord[]>([]);
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState<string>('ALL');
  const [settingsData, setSettingsData] = useState<AdminSettingsResponse | null>(null);
  const [settingsDraft, setSettingsDraft] = useState<Record<string, number | boolean>>({});
  const [savingSettings, setSavingSettings] = useState(false);

  // Reports state
  const [selectedReportId, setSelectedReportId] = useState<number>(1);
  const [reportResult, setReportResult] = useState<ReportApiResponse | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);

  // Create User form state
  const [showCreateUser, setShowCreateUser] = useState(false);
  const [newUserName, setNewUserName] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserOrgId, setNewUserOrgId] = useState<number>(organizations[0]?.organization_id ?? 1);
  const [newUserRole, setNewUserRole] = useState<RoleCode>('VIEWER');
  const [newUserAdmin, setNewUserAdmin] = useState(false);
  const [creatingUser, setCreatingUser] = useState(false);

  const notify = (text: string, tone: 'info' | 'error' = 'info') => setNotice({ text, tone });

  const loadSection = useCallback(
    async (section: AdminNavPage) => {
      setLoading(true);
      setNotice(null);
      try {
        switch (section) {
          case 'admin-dashboard':
            setDashboard(await adminApi.dashboard(apiBaseUrl));
            break;
          case 'admin-users':
            setUsers(await adminApi.listUsers(apiBaseUrl));
            break;
          case 'admin-targets':
            setTargets(await adminApi.listTargets(apiBaseUrl));
            break;
          case 'admin-scans':
            setScans(await adminApi.listScans(apiBaseUrl));
            break;
          case 'admin-vulnerabilities':
            setVulns(await adminApi.listVulnerabilities(apiBaseUrl, vulnSeverityFilter));
            break;
          case 'admin-reports': {
            const reportMeta =
              ADMIN_REPORT_CATALOG.find((r) => r.id === selectedReportId) ?? ADMIN_REPORT_CATALOG[0];
            setReportError(null);
            try {
              setReportResult(await adminApi.runReport(apiBaseUrl, reportMeta.key));
            } catch (err) {
              setReportResult(null);
              setReportError((err as Error).message);
            }
            break;
          }
          case 'admin-scanner-config':
            setScannerModules(await adminApi.getScannerConfig(apiBaseUrl));
            break;
          case 'admin-audit-logs':
            setAuditLogs(await adminApi.listAuditLogs(apiBaseUrl, auditOutcomeFilter));
            break;
          case 'admin-system-settings': {
            const res = await adminApi.getSettings(apiBaseUrl);
            setSettingsData(res);
            const draft: Record<string, number | boolean> = {};
            for (const entry of res.settings) {
              if (typeof entry.setting_value === 'number' || typeof entry.setting_value === 'boolean') {
                draft[entry.setting_key] = entry.setting_value;
              }
            }
            setSettingsDraft(draft);
            break;
          }
        }
      } catch (err) {
        notify(`Admin API request failed: ${(err as Error).message}`, 'error');
      } finally {
        setLoading(false);
      }
    },
    [apiBaseUrl, auditOutcomeFilter, selectedReportId, vulnSeverityFilter],
  );

  useEffect(() => {
    setPage(initialPage);
  }, [initialPage]);

  useEffect(() => {
    void loadSection(page);
  }, [page, loadSection]);

  const navigate = (dest: AdminNavPage) => {
    setNotice(null);
    setPage(dest);
    onPageChange?.(dest);
    setMobileNavOpen(false);
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingUser(true);
    try {
      await adminApi.createUser(apiBaseUrl, {
        full_name: newUserName.trim(),
        email: newUserEmail.trim(),
        password: newUserPassword,
        organization_id: newUserOrgId,
        role_code: newUserRole,
        is_platform_admin: newUserAdmin,
      });
      setNewUserName('');
      setNewUserEmail('');
      setNewUserPassword('');
      setNewUserRole('VIEWER');
      setNewUserAdmin(false);
      setShowCreateUser(false);
      notify('User account created and recorded in audit log.');
      await loadSection('admin-users');
    } catch (err) {
      notify(`Failed to create user: ${(err as Error).message}`, 'error');
    } finally {
      setCreatingUser(false);
    }
  };

  const handleUpdateUser = async (
    userId: number,
    payload: { role_code?: RoleCode; account_status?: AccountStatus; is_platform_admin?: boolean },
  ) => {
    try {
      await adminApi.updateUser(apiBaseUrl, userId, payload);
      notify(`Updated user #${userId} and logged administrative action.`);
      await loadSection('admin-users');
    } catch (err) {
      notify(`Update denied: ${(err as Error).message}`, 'error');
    }
  };

  const handleTargetAuth = async (targetId: number, status: 'AUTHORIZED' | 'REVOKED') => {
    try {
      await adminApi.updateTargetAuth(apiBaseUrl, targetId, status);
      notify(`Target #${targetId} marked ${status}.`);
      await loadSection('admin-targets');
    } catch (err) {
      notify(`Target update failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleCancelScan = async (scanId: number) => {
    try {
      await adminApi.cancelScan(apiBaseUrl, scanId);
      notify(`Cancelled scan job #${scanId}.`);
      await loadSection('admin-scans');
    } catch (err) {
      notify(`Cancel failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleVulnStatus = async (vulnId: number, status: VulnStatus) => {
    try {
      await adminApi.updateVulnStatus(apiBaseUrl, vulnId, status);
      notify(`Updated finding #${vulnId} status to ${status}.`);
      await loadSection('admin-vulnerabilities');
    } catch (err) {
      notify(`Status update failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleScannerModuleUpdate = async (
    testId: number,
    payload: { is_enabled?: boolean; default_severity?: Severity },
  ) => {
    try {
      await adminApi.updateScannerModule(apiBaseUrl, testId, payload);
      notify(`Updated scanner module #${testId}.`);
      await loadSection('admin-scanner-config');
    } catch (err) {
      notify(`Scanner config update failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      const payload = {
        max_requests_per_sec: Number(settingsDraft.max_requests_per_sec ?? 5),
        max_pages_per_scan: Number(settingsDraft.max_pages_per_scan ?? 100),
        allow_private_lab_targets: Boolean(settingsDraft.allow_private_lab_targets),
        require_target_authorization: Boolean(settingsDraft.require_target_authorization),
        registration_enabled: Boolean(settingsDraft.registration_enabled),
        audit_retention_days: Number(settingsDraft.audit_retention_days ?? 365),
        session_timeout_minutes: Number(settingsDraft.session_timeout_minutes ?? 60),
      };
      await adminApi.updateSettings(apiBaseUrl, payload);
      notify('System settings saved and logged to audit trail.');
      await loadSection('admin-system-settings');
    } catch (err) {
      notify(`Settings update rejected: ${(err as Error).message}`, 'error');
    } finally {
      setSavingSettings(false);
    }
  };

  const activeNavLabel = ADMIN_NAV_ITEMS.find((n) => n.id === page)?.label ?? 'Admin Dashboard';

  const sidebarContent = (
    <div className="h-full flex flex-col bg-[#171717] border-r border-[#2b2b2b]">
      <div className="px-5 py-5 border-b border-[#2b2b2b] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <WebQilaLogo size={32} />
          <div className="min-w-0">
            <div className="text-base font-bold tracking-tight text-white truncate">WebQila</div>
            <p className="text-[11px] text-[#FACC15] leading-tight truncate font-medium">Admin Panel</p>
          </div>
        </div>
        <button
          onClick={() => setMobileNavOpen(false)}
          className="md:hidden text-[#B3B3B3] hover:text-white p-1"
          aria-label="Close navigation"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {ADMIN_NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const isActive = page === id;
          return (
            <button
              key={id}
              onClick={() => navigate(id)}
              className={`w-full flex items-center gap-3 px-3 py-2.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                isActive
                  ? 'bg-[#FACC15] text-[#111111] font-semibold'
                  : 'text-[#B3B3B3] hover:bg-[#242424] hover:text-white'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span className="truncate">{label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-3 border-t border-[#2b2b2b] space-y-2">
        <button
          onClick={onBackToUser}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-[#F5F5F5] bg-[#242424] hover:bg-[#2e2e2e] border border-[#323232] rounded-md transition-colors cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to User Dashboard
        </button>
        <p className="px-1 text-[11px] text-[#8F8F8F] truncate">
          {currentUser.full_name} · Admin
        </p>
      </div>
    </div>
  );

  const reportHeaders =
    reportResult && reportResult.rows.length > 0 ? Object.keys(reportResult.rows[0]) : [];

  return (
    <div className="min-h-screen flex bg-[#111111] text-[#F5F5F5]">
      <aside className="hidden md:block print:hidden w-60 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 md:hidden flex">
          <div className="w-64 max-w-[80vw] h-full">{sidebarContent}</div>
          <div className="flex-1 bg-black/70" onClick={() => setMobileNavOpen(false)} />
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="print:hidden h-14 bg-[#171717] border-b border-[#2b2b2b] px-4 md:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileNavOpen(true)}
              className="md:hidden text-[#B3B3B3] hover:text-white p-1"
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs text-[#8F8F8F] whitespace-nowrap truncate">
              WebQila Admin <span className="mx-1.5">/</span>{' '}
              <span className="text-white font-medium">{activeNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={() => void loadSection(page)}
              disabled={loading}
              title="Refresh live admin data"
              className="p-1.5 text-[#B3B3B3] hover:text-white border border-[#323232] bg-[#242424] rounded-md cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <button
              onClick={onBackToUser}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#F5F5F5] bg-[#242424] hover:bg-[#2e2e2e] border border-[#323232] rounded-md cursor-pointer"
            >
              User Dashboard
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 md:p-6 max-w-[1280px] w-full mx-auto space-y-6">
          {notice && (
            <div
              className={`px-4 py-2.5 text-xs rounded-md flex items-center justify-between gap-4 border ${
                notice.tone === 'error'
                  ? 'bg-red-950/50 border-red-900 text-red-200'
                  : 'bg-[#242424] border-[#323232] text-[#F5F5F5]'
              }`}
            >
              <span>{notice.text}</span>
              <button onClick={() => setNotice(null)} className="text-[#FACC15] hover:underline shrink-0 cursor-pointer">
                Dismiss
              </button>
            </div>
          )}

          {/* 1. Admin Dashboard */}
          {page === 'admin-dashboard' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">Admin Dashboard</h1>
                <p className="mt-1 text-sm text-[#B3B3B3]">
                  Live platform-wide counts retrieved directly from the backend database.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-[#242424] border border-[#323232] rounded-lg p-5">
                  <p className="text-xs text-[#8F8F8F]">Registered Users</p>
                  <p className="mt-2 text-3xl font-semibold text-white tabular-nums">
                    {dashboard ? dashboard.users.total : '—'}
                  </p>
                  <p className="mt-2 text-xs text-[#B3B3B3] tabular-nums">
                    {dashboard
                      ? `${dashboard.users.active} active · ${dashboard.users.suspended} suspended · ${dashboard.users.admins} admin`
                      : 'Awaiting live API response'}
                  </p>
                </div>
                <div className="bg-[#242424] border border-[#323232] rounded-lg p-5">
                  <p className="text-xs text-[#8F8F8F]">Targets</p>
                  <p className="mt-2 text-3xl font-semibold text-white tabular-nums">
                    {dashboard ? dashboard.targets.total : '—'}
                  </p>
                  <p className="mt-2 text-xs text-[#B3B3B3] tabular-nums">
                    {dashboard
                      ? `${dashboard.targets.authorized} authorized · ${dashboard.targets.pending} pending · ${dashboard.targets.revoked} revoked`
                      : 'Awaiting live API response'}
                  </p>
                </div>
                <div className="bg-[#242424] border border-[#323232] rounded-lg p-5">
                  <p className="text-xs text-[#8F8F8F]">Scan Jobs</p>
                  <p className="mt-2 text-3xl font-semibold text-white tabular-nums">
                    {dashboard ? dashboard.scans.total : '—'}
                  </p>
                  <p className="mt-2 text-xs text-[#B3B3B3] tabular-nums">
                    {dashboard
                      ? `${dashboard.scans.running} running · ${dashboard.scans.queued} queued · ${dashboard.scans.completed} done`
                      : 'Awaiting live API response'}
                  </p>
                </div>
                <div className="bg-[#242424] border border-[#323232] rounded-lg p-5">
                  <p className="text-xs text-[#8F8F8F]">Open Vulnerabilities</p>
                  <p className="mt-2 text-3xl font-semibold text-[#FACC15] tabular-nums">
                    {dashboard ? dashboard.vulnerabilities.open : '—'}
                  </p>
                  <p className="mt-2 text-xs text-[#B3B3B3] tabular-nums">
                    {dashboard
                      ? `${dashboard.vulnerabilities.critical} critical · ${dashboard.vulnerabilities.high} high · ${dashboard.vulnerabilities.total} total`
                      : 'Awaiting live API response'}
                  </p>
                </div>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="px-5 py-3.5 border-b border-[#323232] flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-white">Recent Audit Activity</h2>
                  <button
                    onClick={() => navigate('admin-audit-logs')}
                    className="text-xs text-[#FACC15] hover:underline cursor-pointer"
                  >
                    View all logs
                  </button>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-2.5">Action</th>
                        <th className="text-left font-medium px-4 py-2.5">Actor</th>
                        <th className="text-left font-medium px-4 py-2.5">Entity</th>
                        <th className="text-left font-medium px-4 py-2.5">Outcome</th>
                        <th className="text-right font-medium px-5 py-2.5">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#323232] text-xs">
                      {dashboard?.recent_audit_logs.map((log) => (
                        <tr key={log.audit_log_id} className="hover:bg-[#2a2a2a]">
                          <td className="px-5 py-2.5 font-mono text-white">{log.action_type}</td>
                          <td className="px-4 py-2.5 text-[#D4D4D4]">{log.actor_name}</td>
                          <td className="px-4 py-2.5 text-[#8F8F8F]">{log.entity_type}</td>
                          <td
                            className={`px-4 py-2.5 font-medium ${
                              log.outcome === 'SUCCESS'
                                ? 'text-emerald-400'
                                : log.outcome === 'DENIED'
                                  ? 'text-red-400'
                                  : 'text-[#FACC15]'
                            }`}
                          >
                            {log.outcome}
                          </td>
                          <td className="px-5 py-2.5 text-right font-mono text-[#8F8F8F] tabular-nums">
                            {log.created_at}
                          </td>
                        </tr>
                      ))}
                      {(!dashboard || dashboard.recent_audit_logs.length === 0) && (
                        <tr>
                          <td colSpan={5} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {loading ? 'Loading live dashboard data…' : 'No audit events recorded yet.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 2. User Management */}
          {page === 'admin-users' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5 flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-semibold tracking-tight text-white">User Management</h1>
                  <p className="mt-1 text-sm text-[#B3B3B3]">
                    Create accounts, assign roles, manage platform admin privileges, and suspend or deactivate users.
                  </p>
                </div>
                <button
                  onClick={() => setShowCreateUser((v) => !v)}
                  className="px-4 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md cursor-pointer"
                >
                  {showCreateUser ? 'Close Form' : 'Create User'}
                </button>
              </div>

              {showCreateUser && (
                <form
                  onSubmit={(e) => void handleCreateUser(e)}
                  className="bg-[#242424] border border-[#323232] rounded-lg p-5 grid grid-cols-1 md:grid-cols-3 gap-4"
                >
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Full Name</label>
                    <input
                      value={newUserName}
                      onChange={(e) => setNewUserName(e.target.value)}
                      required
                      minLength={2}
                      placeholder="Alex Mercer"
                      className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Email</label>
                    <input
                      type="email"
                      value={newUserEmail}
                      onChange={(e) => setNewUserEmail(e.target.value)}
                      required
                      placeholder="alex@example.com"
                      className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Temporary Password</label>
                    <input
                      type="password"
                      value={newUserPassword}
                      onChange={(e) => setNewUserPassword(e.target.value)}
                      required
                      minLength={8}
                      placeholder="Min 8 characters"
                      className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Organization</label>
                    <select
                      value={newUserOrgId}
                      onChange={(e) => setNewUserOrgId(Number(e.target.value))}
                      className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                    >
                      {organizations.map((o) => (
                        <option key={o.organization_id} value={o.organization_id}>
                          {o.organization_name}
                        </option>
                      ))}
                      {organizations.length === 0 && <option value={1}>Default Org (#1)</option>}
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Role</label>
                    <select
                      value={newUserRole}
                      onChange={(e) => setNewUserRole(e.target.value as RoleCode)}
                      className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                    >
                      {ROLE_OPTIONS.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="flex flex-col justify-end gap-3">
                    <label className="flex items-center gap-2 text-xs text-[#F5F5F5] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={newUserAdmin}
                        onChange={(e) => setNewUserAdmin(e.target.checked)}
                        className="accent-[#FACC15]"
                      />
                      Grant Platform Admin privileges
                    </label>
                    <button
                      type="submit"
                      disabled={creatingUser}
                      className="px-4 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md disabled:opacity-60 cursor-pointer"
                    >
                      {creatingUser ? 'Creating…' : 'Create Account'}
                    </button>
                  </div>
                </form>
              )}

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-3">User</th>
                        <th className="text-left font-medium px-4 py-3">Role</th>
                        <th className="text-left font-medium px-4 py-3">Admin</th>
                        <th className="text-left font-medium px-4 py-3">Status</th>
                        <th className="text-right font-medium px-4 py-3">Targets / Scans</th>
                        <th className="text-right font-medium px-5 py-3">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#323232] text-xs">
                      {users.map((u) => {
                        const isSelf = u.user_id === currentUser.user_id;
                        return (
                          <tr key={u.user_id} className="hover:bg-[#2a2a2a]">
                            <td className="px-5 py-3">
                              <p className="font-medium text-white">
                                {u.full_name} {isSelf && <span className="text-[#8F8F8F]">(you)</span>}
                              </p>
                              <p className="text-[11px] font-mono text-[#8F8F8F]">{u.email}</p>
                            </td>
                            <td className="px-4 py-3">
                              <select
                                value={u.role_code}
                                onChange={(e) =>
                                  void handleUpdateUser(u.user_id, { role_code: e.target.value as RoleCode })
                                }
                                className="px-2 py-1 text-xs bg-[#171717] border border-[#323232] rounded text-white focus:outline-none focus:border-[#FACC15]"
                              >
                                {ROLE_OPTIONS.map((r) => (
                                  <option key={r} value={r}>
                                    {r}
                                  </option>
                                ))}
                              </select>
                            </td>
                            <td className="px-4 py-3">
                              <button
                                disabled={isSelf && u.is_platform_admin}
                                onClick={() =>
                                  void handleUpdateUser(u.user_id, { is_platform_admin: !u.is_platform_admin })
                                }
                                title={
                                  isSelf && u.is_platform_admin
                                    ? 'Admins cannot remove their own admin privileges'
                                    : 'Toggle platform admin role'
                                }
                                className={`font-medium disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed ${
                                  u.is_platform_admin ? 'text-[#FACC15]' : 'text-[#8F8F8F] hover:text-white'
                                }`}
                              >
                                {u.is_platform_admin ? 'YES' : 'NO'}
                              </button>
                            </td>
                            <td className={`px-4 py-3 font-medium ${accountStatusClass(u.account_status)}`}>
                              {u.account_status}
                            </td>
                            <td className="px-4 py-3 text-right font-mono text-[#B3B3B3] tabular-nums">
                              {u.target_count} / {u.scan_count}
                            </td>
                            <td className="px-5 py-3 text-right space-x-3 whitespace-nowrap">
                              {u.account_status !== 'ACTIVE' && (
                                <button
                                  onClick={() => void handleUpdateUser(u.user_id, { account_status: 'ACTIVE' })}
                                  className="text-emerald-400 font-medium hover:underline cursor-pointer"
                                >
                                  Activate
                                </button>
                              )}
                              {u.account_status === 'ACTIVE' && (
                                <button
                                  disabled={isSelf}
                                  onClick={() => void handleUpdateUser(u.user_id, { account_status: 'SUSPENDED' })}
                                  className="text-[#FACC15] font-medium hover:underline disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                                >
                                  Suspend
                                </button>
                              )}
                              {u.account_status !== 'DEACTIVATED' && (
                                <button
                                  disabled={isSelf}
                                  onClick={() => void handleUpdateUser(u.user_id, { account_status: 'DEACTIVATED' })}
                                  className="text-red-400 font-medium hover:underline disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                                >
                                  Deactivate
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                      {users.length === 0 && (
                        <tr>
                          <td colSpan={6} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {loading ? 'Loading users…' : 'No user accounts returned.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 3. Target Management */}
          {page === 'admin-targets' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">Target Management</h1>
                <p className="mt-1 text-sm text-[#B3B3B3]">
                  Review all registered targets across users and control scanning authorization.
                </p>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-3">Target</th>
                        <th className="text-left font-medium px-4 py-3">Owner</th>
                        <th className="text-left font-medium px-4 py-3">Environment</th>
                        <th className="text-left font-medium px-4 py-3">Authorization</th>
                        <th className="text-right font-medium px-4 py-3">Rate Limit</th>
                        <th className="text-right font-medium px-5 py-3">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#323232] text-xs">
                      {targets.map((t) => (
                        <tr key={t.target_id} className="hover:bg-[#2a2a2a]">
                          <td className="px-5 py-3">
                            <p className="font-medium text-white">{t.target_name}</p>
                            <p className="text-[11px] font-mono text-[#8F8F8F]">
                              {t.base_url}
                              {t.scope_pattern}
                            </p>
                          </td>
                          <td className="px-4 py-3">
                            <p className="text-[#F5F5F5]">{t.owner_name}</p>
                            <p className="text-[11px] text-[#8F8F8F]">{t.owner_email}</p>
                          </td>
                          <td className="px-4 py-3 text-[#B3B3B3]">{t.environment}</td>
                          <td
                            className={`px-4 py-3 font-medium ${
                              t.authorization_status === 'AUTHORIZED'
                                ? 'text-emerald-400'
                                : t.authorization_status === 'REVOKED'
                                  ? 'text-red-400'
                                  : 'text-[#FACC15]'
                            }`}
                          >
                            {t.authorization_status}
                          </td>
                          <td className="px-4 py-3 text-right font-mono text-[#B3B3B3] tabular-nums">
                            {t.max_requests_per_sec} rps
                          </td>
                          <td className="px-5 py-3 text-right space-x-3 whitespace-nowrap">
                            {t.authorization_status !== 'AUTHORIZED' ? (
                              <button
                                onClick={() => void handleTargetAuth(t.target_id, 'AUTHORIZED')}
                                className="text-emerald-400 font-medium hover:underline cursor-pointer"
                              >
                                Authorize
                              </button>
                            ) : (
                              <button
                                onClick={() => void handleTargetAuth(t.target_id, 'REVOKED')}
                                className="text-red-400 font-medium hover:underline cursor-pointer"
                              >
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                      {targets.length === 0 && (
                        <tr>
                          <td colSpan={6} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {loading ? 'Loading targets…' : 'No targets registered yet.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 4. Scan Management */}
          {page === 'admin-scans' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">Scan Management</h1>
                <p className="mt-1 text-sm text-[#B3B3B3]">
                  Monitor scan jobs across all users and cancel queued or running executions.
                </p>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-3">Scan ID</th>
                        <th className="text-left font-medium px-4 py-3">Target</th>
                        <th className="text-left font-medium px-4 py-3">Triggered By</th>
                        <th className="text-left font-medium px-4 py-3">Profile</th>
                        <th className="text-left font-medium px-4 py-3">Status</th>
                        <th className="text-right font-medium px-4 py-3">Findings</th>
                        <th className="text-right font-medium px-5 py-3">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#323232] text-xs">
                      {scans.map((s) => (
                        <tr key={s.scan_id} className="hover:bg-[#2a2a2a]">
                          <td className="px-5 py-3 font-mono text-[#B3B3B3] tabular-nums">#{s.scan_id}</td>
                          <td className="px-4 py-3">
                            <p className="font-medium text-white">{s.target_name}</p>
                            <p className="text-[11px] font-mono text-[#8F8F8F]">{s.queued_at}</p>
                          </td>
                          <td className="px-4 py-3 text-[#D4D4D4]">{s.triggered_by}</td>
                          <td className="px-4 py-3 text-[#B3B3B3]">{s.scan_profile}</td>
                          <td
                            className={`px-4 py-3 font-medium ${
                              s.scan_status === 'COMPLETED'
                                ? 'text-emerald-400'
                                : s.scan_status === 'FAILED' || s.scan_status === 'CANCELLED'
                                  ? 'text-red-400'
                                  : 'text-[#FACC15]'
                            }`}
                          >
                            {s.scan_status}
                          </td>
                          <td className="px-4 py-3 text-right font-mono text-white tabular-nums">
                            {s.vulns_found}
                          </td>
                          <td className="px-5 py-3 text-right whitespace-nowrap">
                            {s.scan_status === 'QUEUED' || s.scan_status === 'RUNNING' ? (
                              <button
                                onClick={() => void handleCancelScan(s.scan_id)}
                                className="text-red-400 font-medium hover:underline cursor-pointer"
                              >
                                Cancel
                              </button>
                            ) : (
                              <span className="text-[#737373]">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                      {scans.length === 0 && (
                        <tr>
                          <td colSpan={7} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {loading ? 'Loading scan jobs…' : 'No scan jobs found.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 5. Vulnerability Overview */}
          {page === 'admin-vulnerabilities' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5 flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-semibold tracking-tight text-white">
                    Vulnerability Overview
                  </h1>
                  <p className="mt-1 text-sm text-[#B3B3B3]">
                    Platform-wide findings across all registered targets and users.
                  </p>
                </div>
                <select
                  value={vulnSeverityFilter}
                  onChange={(e) => setVulnSeverityFilter(e.target.value)}
                  className="px-3 py-2 text-xs bg-[#242424] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                >
                  <option value="ALL">All Severities</option>
                  {SEVERITY_OPTIONS.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-3">Finding</th>
                        <th className="text-left font-medium px-4 py-3">Target / Owner</th>
                        <th className="text-left font-medium px-4 py-3">Category</th>
                        <th className="text-left font-medium px-4 py-3">Severity</th>
                        <th className="text-left font-medium px-5 py-3">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#323232] text-xs">
                      {vulns.map((v) => (
                        <tr key={v.vulnerability_id} className="hover:bg-[#2a2a2a]">
                          <td className="px-5 py-3">
                            <p className="font-medium text-white">{v.title}</p>
                            <p className="text-[11px] font-mono text-[#8F8F8F]">
                              {v.detector_code} · {v.endpoint}
                            </p>
                          </td>
                          <td className="px-4 py-3">
                            <p className="text-[#F5F5F5]">{v.target_name}</p>
                            <p className="text-[11px] text-[#8F8F8F]">{v.owner_name}</p>
                          </td>
                          <td className="px-4 py-3 text-[#B3B3B3]">
                            {CATEGORY_LABEL[v.category] ?? v.category}
                          </td>
                          <td className={`px-4 py-3 font-semibold ${severityClass(v.severity)}`}>
                            {v.severity}
                          </td>
                          <td className="px-5 py-3">
                            <select
                              value={v.status}
                              onChange={(e) =>
                                void handleVulnStatus(v.vulnerability_id, e.target.value as VulnStatus)
                              }
                              className="px-2 py-1 text-xs bg-[#171717] border border-[#323232] rounded text-white focus:outline-none focus:border-[#FACC15]"
                            >
                              {VULN_STATUS_OPTIONS.map((st) => (
                                <option key={st} value={st}>
                                  {st}
                                </option>
                              ))}
                            </select>
                          </td>
                        </tr>
                      ))}
                      {vulns.length === 0 && (
                        <tr>
                          <td colSpan={5} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {loading ? 'Loading vulnerabilities…' : 'No matching vulnerabilities.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 6. Reports */}
          {page === 'admin-reports' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">Platform Reports</h1>
                <p className="mt-1 text-sm text-[#B3B3B3]">
                  Execute analytical SQL reports across all organizations and users.
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
                <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                  <div className="px-4 py-3 bg-[#171717] border-b border-[#323232] text-xs font-medium text-[#B3B3B3]">
                    Report Catalog
                  </div>
                  <ul className="divide-y divide-[#323232]">
                    {ADMIN_REPORT_CATALOG.map((r) => (
                      <li key={r.id}>
                        <button
                          onClick={() => setSelectedReportId(r.id)}
                          className={`w-full text-left px-4 py-2.5 text-xs transition-colors flex items-start gap-2.5 cursor-pointer ${
                            selectedReportId === r.id
                              ? 'bg-[#2f2b16] text-[#FACC15] font-medium'
                              : 'text-[#F5F5F5] hover:bg-[#2a2a2a]'
                          }`}
                        >
                          <span className="font-mono text-[#8F8F8F] tabular-nums shrink-0">
                            {String(r.id).padStart(2, '0')}
                          </span>
                          <span>{r.title}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="lg:col-span-2 bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-[#323232] flex items-center justify-between gap-2">
                    <h2 className="text-sm font-semibold text-white">
                      {ADMIN_REPORT_CATALOG.find((r) => r.id === selectedReportId)?.title}
                    </h2>
                    <span className="text-xs font-mono text-[#8F8F8F] tabular-nums">
                      {loading ? 'Running…' : `${reportResult?.row_count ?? 0} row(s)`}
                    </span>
                  </div>
                  {reportError && (
                    <div className="px-5 py-3 bg-red-950/50 border-b border-red-900 text-xs text-red-300">
                      Query failed: {reportError}
                    </div>
                  )}
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      {reportHeaders.length > 0 && (
                        <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                          <tr>
                            {reportHeaders.map((h) => (
                              <th key={h} className="text-left font-medium px-5 py-2.5">
                                {h}
                              </th>
                            ))}
                          </tr>
                        </thead>
                      )}
                      <tbody className="divide-y divide-[#323232] text-xs">
                        {reportResult && reportResult.rows.length > 0 ? (
                          reportResult.rows.map((row, idx) => (
                            <tr key={idx} className="hover:bg-[#2a2a2a]">
                              {reportHeaders.map((h) => (
                                <td key={h} className="px-5 py-2.5 font-mono text-[#F5F5F5] tabular-nums">
                                  {String(row[h] ?? '—')}
                                </td>
                              ))}
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td className="px-5 py-8 text-center text-[#8F8F8F]">
                              {loading ? 'Running platform report…' : 'No rows returned.'}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* 7. Scanner Configuration */}
          {page === 'admin-scanner-config' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">
                  Scanner Configuration
                </h1>
                <p className="mt-1 text-sm text-[#A1A1AA]">
                  Enable or disable WebQila detector modules and set default finding severities.
                </p>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-3">Detector</th>
                        <th className="text-left font-medium px-4 py-3">Category</th>
                        <th className="text-left font-medium px-4 py-3">Default Severity</th>
                        <th className="text-right font-medium px-5 py-3">Module State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#323232] text-xs">
                      {scannerModules.map((mod) => (
                        <tr key={mod.test_id} className="hover:bg-[#2a2a2a]">
                          <td className="px-5 py-3">
                            <p className="font-medium text-white">{mod.test_name}</p>
                            <p className="text-[11px] font-mono text-[#8F8F8F]">{mod.detector_code}</p>
                          </td>
                          <td className="px-4 py-3 text-[#B3B3B3]">
                            {CATEGORY_LABEL[mod.category] ?? mod.category}
                          </td>
                          <td className="px-4 py-3">
                            <select
                              value={mod.default_severity}
                              onChange={(e) =>
                                void handleScannerModuleUpdate(mod.test_id, {
                                  default_severity: e.target.value as Severity,
                                })
                              }
                              className="px-2 py-1 text-xs bg-[#171717] border border-[#323232] rounded text-white focus:outline-none focus:border-[#FACC15]"
                            >
                              {SEVERITY_OPTIONS.map((sev) => (
                                <option key={sev} value={sev}>
                                  {sev}
                                </option>
                              ))}
                            </select>
                          </td>
                          <td className="px-5 py-3 text-right">
                            <button
                              onClick={() =>
                                void handleScannerModuleUpdate(mod.test_id, {
                                  is_enabled: !mod.is_enabled,
                                })
                              }
                              className={`px-3 py-1 text-xs font-semibold rounded cursor-pointer ${
                                mod.is_enabled
                                  ? 'bg-[#FACC15] text-[#111111] hover:bg-[#EAB308]'
                                  : 'bg-[#171717] text-[#8F8F8F] border border-[#323232] hover:text-white'
                              }`}
                            >
                              {mod.is_enabled ? 'Enabled' : 'Disabled'}
                            </button>
                          </td>
                        </tr>
                      ))}
                      {scannerModules.length === 0 && (
                        <tr>
                          <td colSpan={4} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {loading ? 'Loading detector modules…' : 'No scanner modules found.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 8. Audit Logs */}
          {page === 'admin-audit-logs' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5 flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-semibold tracking-tight text-white">Audit Logs</h1>
                  <p className="mt-1 text-sm text-[#B3B3B3]">
                    Security events, RBAC denials, and administrative changes recorded server-side.
                  </p>
                </div>
                <select
                  value={auditOutcomeFilter}
                  onChange={(e) => setAuditOutcomeFilter(e.target.value)}
                  className="px-3 py-2 text-xs bg-[#242424] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                >
                  <option value="ALL">All Outcomes</option>
                  <option value="SUCCESS">SUCCESS</option>
                  <option value="DENIED">DENIED</option>
                  <option value="FAILURE">FAILURE</option>
                </select>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-3">Action</th>
                        <th className="text-left font-medium px-4 py-3">Actor</th>
                        <th className="text-left font-medium px-4 py-3">Target</th>
                        <th className="text-left font-medium px-4 py-3">Source IP</th>
                        <th className="text-left font-medium px-4 py-3">Outcome</th>
                        <th className="text-right font-medium px-5 py-3">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#323232] text-xs">
                      {auditLogs.map((log) => (
                        <tr key={log.audit_log_id} className="hover:bg-[#2a2a2a]">
                          <td className="px-5 py-3 font-mono text-white">{log.action_type}</td>
                          <td className="px-4 py-3 text-[#D4D4D4]">{log.actor_name}</td>
                          <td className="px-4 py-3 text-[#8F8F8F]">
                            {log.entity_type}
                            {log.entity_id !== null ? ` #${log.entity_id}` : ''}
                          </td>
                          <td className="px-4 py-3 font-mono text-[#8F8F8F]">{log.source_ip}</td>
                          <td
                            className={`px-4 py-3 font-medium ${
                              log.outcome === 'SUCCESS'
                                ? 'text-emerald-400'
                                : log.outcome === 'DENIED'
                                  ? 'text-red-400'
                                  : 'text-[#FACC15]'
                            }`}
                          >
                            {log.outcome}
                          </td>
                          <td className="px-5 py-3 text-right font-mono text-[#8F8F8F] tabular-nums">
                            {log.created_at}
                          </td>
                        </tr>
                      ))}
                      {auditLogs.length === 0 && (
                        <tr>
                          <td colSpan={6} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {loading ? 'Loading audit trail…' : 'No audit logs match this filter.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 9. System Settings */}
          {page === 'admin-system-settings' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">System Settings</h1>
                <p className="mt-1 text-sm text-[#B3B3B3]">
                  Configure safe scan limits, registration policy, and retention windows stored in the database.
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
                <form
                  onSubmit={(e) => void handleSaveSettings(e)}
                  className="lg:col-span-2 bg-[#242424] border border-[#323232] rounded-lg p-6 space-y-5"
                >
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs font-medium text-[#B3B3B3] mb-1">
                        Max Requests / Second (1–50)
                      </label>
                      <input
                        type="number"
                        min={1}
                        max={50}
                        value={Number(settingsDraft.max_requests_per_sec ?? 5)}
                        onChange={(e) =>
                          setSettingsDraft((d) => ({ ...d, max_requests_per_sec: Number(e.target.value) }))
                        }
                        className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[#B3B3B3] mb-1">
                        Max Pages / Scan (1–5000)
                      </label>
                      <input
                        type="number"
                        min={1}
                        max={5000}
                        value={Number(settingsDraft.max_pages_per_scan ?? 100)}
                        onChange={(e) =>
                          setSettingsDraft((d) => ({ ...d, max_pages_per_scan: Number(e.target.value) }))
                        }
                        className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[#B3B3B3] mb-1">
                        Audit Log Retention Days (7–3650)
                      </label>
                      <input
                        type="number"
                        min={7}
                        max={3650}
                        value={Number(settingsDraft.audit_retention_days ?? 365)}
                        onChange={(e) =>
                          setSettingsDraft((d) => ({ ...d, audit_retention_days: Number(e.target.value) }))
                        }
                        className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[#B3B3B3] mb-1">
                        Session Timeout Minutes (5–1440)
                      </label>
                      <input
                        type="number"
                        min={5}
                        max={1440}
                        value={Number(settingsDraft.session_timeout_minutes ?? 60)}
                        onChange={(e) =>
                          setSettingsDraft((d) => ({
                            ...d,
                            session_timeout_minutes: Number(e.target.value),
                          }))
                        }
                        className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                      />
                    </div>
                  </div>

                  <div className="pt-4 border-t border-[#323232] space-y-3 text-xs">
                    <label className="flex items-center gap-2.5 text-[#F5F5F5] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(settingsDraft.require_target_authorization ?? true)}
                        onChange={(e) =>
                          setSettingsDraft((d) => ({ ...d, require_target_authorization: e.target.checked }))
                        }
                        className="accent-[#FACC15]"
                      />
                      Require explicit target authorization before launching scans
                    </label>
                    <label className="flex items-center gap-2.5 text-[#F5F5F5] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(settingsDraft.registration_enabled ?? true)}
                        onChange={(e) =>
                          setSettingsDraft((d) => ({ ...d, registration_enabled: e.target.checked }))
                        }
                        className="accent-[#FACC15]"
                      />
                      Allow self-service user registration (always assigned VIEWER role)
                    </label>
                    <label
                      className={`flex items-center gap-2.5 ${
                        settingsData?.runtime.is_production
                          ? 'text-[#737373] cursor-not-allowed'
                          : 'text-[#F5F5F5] cursor-pointer'
                      }`}
                    >
                      <input
                        type="checkbox"
                        disabled={Boolean(settingsData?.runtime.is_production)}
                        checked={Boolean(settingsDraft.allow_private_lab_targets ?? false)}
                        onChange={(e) =>
                          setSettingsDraft((d) => ({ ...d, allow_private_lab_targets: e.target.checked }))
                        }
                        className="accent-[#FACC15]"
                      />
                      Allow private lab targets (blocked automatically in production)
                    </label>
                  </div>

                  <div className="pt-3 border-t border-[#323232] flex justify-end">
                    <button
                      type="submit"
                      disabled={savingSettings || !settingsData}
                      className="px-5 py-2.5 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md disabled:opacity-60 cursor-pointer"
                    >
                      {savingSettings ? 'Saving…' : 'Save System Settings'}
                    </button>
                  </div>
                </form>

                <section className="bg-[#242424] border border-[#323232] rounded-lg p-5 space-y-4">
                  <h2 className="text-sm font-semibold text-white">Runtime Environment</h2>
                  <ul className="divide-y divide-[#323232] text-xs">
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">Environment</span>
                      <span className="font-mono text-white">
                        {settingsData ? settingsData.runtime.env : '—'}
                      </span>
                    </li>
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">Production Lock</span>
                      <span
                        className={`font-medium ${
                          settingsData?.runtime.is_production ? 'text-[#FACC15]' : 'text-[#B3B3B3]'
                        }`}
                      >
                        {settingsData ? (settingsData.runtime.is_production ? 'Active' : 'Off') : '—'}
                      </span>
                    </li>
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">Private Lab Env Flag</span>
                      <span className="font-mono text-white">
                        {settingsData
                          ? settingsData.runtime.allow_private_lab_targets_env
                            ? 'true'
                            : 'false'
                          : '—'}
                      </span>
                    </li>
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">RBAC Enforcement</span>
                      <span className="text-emerald-400 font-medium">Server-side</span>
                    </li>
                  </ul>
                </section>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
