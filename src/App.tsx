import { useCallback, useEffect, useState } from 'react';
import {
  BarChart3,
  Clock,
  LayoutDashboard,
  LogOut,
  Menu,
  Play,
  RefreshCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Target,
  X,
} from 'lucide-react';
import { AdminAccessGate } from './components/AdminAccessGate';
import { AdminPanel } from './components/AdminPanel';
import { FindingsView } from './components/FindingsView';
import { OverviewView } from './components/OverviewView';
import { ReportsView } from './components/ReportsView';
import { WebQilaLogo } from './components/WebQilaLogo';
import {
  getDefaultApiBaseUrl,
  setAuthToken,
  webqilaApi,
  type AuthMeResponse,
} from './services/api';
import {
  CATEGORY_LABEL,
  CHECK_CATEGORIES,
  type AdminNavPage,
  type AuditLogRecord,
  type CheckCategory,
  type NavPage,
  type Organization,
  type RemediationTaskRecord,
  type ScanEngine,
  type ScannerEngineStatus,
  type ScanRecord,
  type TargetRecord,
  type VulnerabilityRecord,
  type VulnStatus,
} from './types/webqila';

const ADMIN_PATH_MAP: Record<string, AdminNavPage> = {
  '/admin': 'admin-dashboard',
  '/admin/': 'admin-dashboard',
  '/admin/dashboard': 'admin-dashboard',
  '/admin/users': 'admin-users',
  '/admin/targets': 'admin-targets',
  '/admin/scans': 'admin-scans',
  '/admin/vulnerabilities': 'admin-vulnerabilities',
  '/admin/reports': 'admin-reports',
  '/admin/scanner-config': 'admin-scanner-config',
  '/admin/audit-logs': 'admin-audit-logs',
  '/admin/system-settings': 'admin-system-settings',
};

const ADMIN_PAGE_TO_PATH: Record<AdminNavPage, string> = {
  'admin-dashboard': '/admin',
  'admin-users': '/admin/users',
  'admin-targets': '/admin/targets',
  'admin-scans': '/admin/scans',
  'admin-vulnerabilities': '/admin/vulnerabilities',
  'admin-reports': '/admin/reports',
  'admin-scanner-config': '/admin/scanner-config',
  'admin-audit-logs': '/admin/audit-logs',
  'admin-system-settings': '/admin/system-settings',
};

const USER_PATH_MAP: Record<string, NavPage> = {
  '/': 'dashboard',
  '/dashboard': 'dashboard',
  '/targets': 'targets',
  '/new-scan': 'new-scan',
  '/scan-history': 'scan-history',
  '/vulnerabilities': 'vulnerabilities',
  '/reports': 'reports',
  '/settings': 'settings',
};

function parsePathname(pathname: string): {
  mode: 'user' | 'admin';
  userPage: NavPage;
  adminPage: AdminNavPage;
} {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (clean === '/admin' || clean.startsWith('/admin/')) {
    return {
      mode: 'admin',
      userPage: 'dashboard',
      adminPage: ADMIN_PATH_MAP[clean] ?? 'admin-dashboard',
    };
  }
  return {
    mode: 'user',
    userPage: USER_PATH_MAP[clean] ?? 'dashboard',
    adminPage: 'admin-dashboard',
  };
}

function pushPath(path: string) {
  if (typeof window !== 'undefined' && window.location.pathname !== path) {
    window.history.pushState({}, '', path);
  }
}

const NAV_ITEMS: { id: NavPage; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'targets', label: 'My Targets', icon: Target },
  { id: 'new-scan', label: 'New Scan', icon: Play },
  { id: 'scan-history', label: 'Scan History', icon: Clock },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: BarChart3 },
  { id: 'settings', label: 'Profile and Settings', icon: Settings },
];

export default function App() {
  const initialRoute = parsePathname(typeof window !== 'undefined' ? window.location.pathname : '/');
  const [page, setPage] = useState<NavPage>(initialRoute.userPage);
  const [adminPage, setAdminPage] = useState<AdminNavPage>(initialRoute.adminPage);
  const [viewMode, setViewMode] = useState<'user' | 'admin'>(initialRoute.mode);
  const [adminAuthError, setAdminAuthError] = useState<string | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [apiBaseUrl, setApiBaseUrl] = useState<string>(getDefaultApiBaseUrl());
  const [currentUser, setCurrentUser] = useState<AuthMeResponse | null>(null);
  const [syncing, setSyncing] = useState(false);

  // Genuine backend database state — starts completely empty until authenticated.
  const [orgs, setOrgs] = useState<Organization[]>([]);
  const [targets, setTargets] = useState<TargetRecord[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityRecord[]>([]);
  const [tasks, setTasks] = useState<RemediationTaskRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);

  // Notice banner
  const [notice, setNotice] = useState<{ text: string; tone: 'info' | 'error' } | null>(null);

  // Target form state
  const [targetName, setTargetName] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [targetEnv, setTargetEnv] = useState<TargetRecord['environment']>('STAGING');
  const [targetScope, setTargetScope] = useState('/*');

  // New Scan form state
  const [scanTargetId, setScanTargetId] = useState<number>(0);
  const [scanProfile, setScanProfile] = useState<ScanRecord['scan_profile']>('STANDARD');
  const [scanEngine, setScanEngine] = useState<ScanEngine>('webqila');
  const [scanMaxPages, setScanMaxPages] = useState<number>(50);
  const [scanMaxDepth, setScanMaxDepth] = useState<number>(3);
  const [scanTimeoutSec, setScanTimeoutSec] = useState<number>(10);
  const [scanAuthBearer, setScanAuthBearer] = useState('');
  const [scanAuthCookie, setScanAuthCookie] = useState('');
  const [scanAck, setScanAck] = useState(false);
  const [engineStatuses, setEngineStatuses] = useState<ScannerEngineStatus[]>([]);
  const [enabledChecks, setEnabledChecks] = useState<CheckCategory[]>(CHECK_CATEGORIES.map((c) => c.id));
  const [scanStatusFilter, setScanStatusFilter] = useState<string>('ALL');
  const [scanSearch, setScanSearch] = useState('');

  // Auth form state
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [authName, setAuthName] = useState('');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authBusy, setAuthBusy] = useState(false);

  const isAuthenticated = currentUser !== null;

  const notify = (text: string, tone: 'info' | 'error' = 'info') => setNotice({ text, tone });

  const clearRecords = () => {
    setOrgs([]);
    setTargets([]);
    setScans([]);
    setVulnerabilities([]);
    setTasks([]);
    setAuditLogs([]);
    setScanTargetId(0);
  };

  useEffect(() => {
    const handlePopState = () => {
      const next = parsePathname(window.location.pathname);
      setViewMode(next.mode);
      if (next.mode === 'admin') {
        setAdminPage(next.adminPage);
      } else {
        setPage(next.userPage);
      }
      setNotice(null);
      setAdminAuthError(null);
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const syncLive = useCallback(async (base: string): Promise<AuthMeResponse | null> => {
    setSyncing(true);
    try {
      const [meData, orgData, targetData, scanData, vulnData, taskData] = await Promise.all([
        webqilaApi.me(base),
        webqilaApi.listOrganizations(base),
        webqilaApi.listTargets(base),
        webqilaApi.listScans(base),
        webqilaApi.listVulnerabilities(base),
        webqilaApi.listRemediation(base),
      ]);
      setCurrentUser(meData);
      setOrgs(orgData);
      setTargets(targetData);
      setScans(scanData);
      setVulnerabilities(vulnData);
      setTasks(taskData);
      const firstAuth = targetData.find((t) => t.authorization_status === 'AUTHORIZED') ?? targetData[0];
      setScanTargetId(firstAuth ? firstAuth.target_id : 0);
      try {
        setAuditLogs(await webqilaApi.listAuditLogs(base));
      } catch {
        setAuditLogs([]);
      }
      try {
        setEngineStatuses(await webqilaApi.listScannerEngines(base));
      } catch {
        setEngineStatuses([]);
      }
      notify('Synced records from WebQila backend.');
      return meData;
    } catch (err) {
      notify(`Backend sync failed: ${(err as Error).message}`, 'error');
      return null;
    } finally {
      setSyncing(false);
    }
  }, []);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    try {
      if (authMode === 'login') {
        await webqilaApi.login(apiBaseUrl, authEmail.trim(), authPassword);
      } else {
        await webqilaApi.register(apiBaseUrl, authName.trim(), authEmail.trim(), authPassword);
      }
      setAuthPassword('');
      await syncLive(apiBaseUrl);
    } catch (err) {
      notify(`Authentication failed: ${(err as Error).message}`, 'error');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleAdminGateLogin = async (email: string, password: string) => {
    setAdminAuthError(null);
    try {
      await webqilaApi.login(apiBaseUrl, email, password);
      const meData = await syncLive(apiBaseUrl);
      if (!meData) {
        setAdminAuthError('Signed in, but could not load account profile from the backend.');
        return;
      }
      if (!meData.is_platform_admin) {
        setAdminAuthError('This account does not have platform administrator privileges (403 Forbidden).');
      }
    } catch (err) {
      setAdminAuthError(`Authentication failed: ${(err as Error).message}`);
    }
  };

  const handleSignOut = () => {
    setAuthToken(null);
    setCurrentUser(null);
    setAdminAuthError(null);
    clearRecords();
    if (viewMode === 'user') {
      pushPath('/');
    }
    notify('Signed out. Session token cleared from memory.');
  };

  const handleExecuteReport = useCallback(
    (reportKey: string) => webqilaApi.runReport(apiBaseUrl, reportKey),
    [apiBaseUrl],
  );

  const toggleCheck = (id: CheckCategory) => {
    setEnabledChecks((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleAddTarget = async () => {
    if (!isAuthenticated) {
      notify('Sign in via Profile and Settings before registering targets.', 'error');
      return;
    }
    if (!targetName.trim() || !targetUrl.trim()) {
      notify('Enter both a target name and base URL.', 'error');
      return;
    }
    try {
      const orgId = orgs[0]?.organization_id;
      if (!orgId) {
        notify('No accessible workspace organization found for your account.', 'error');
        return;
      }
      await webqilaApi.createTarget(apiBaseUrl, {
        organization_id: orgId,
        target_name: targetName.trim(),
        base_url: targetUrl.trim(),
        allow_private_ip: true,
        environment: targetEnv,
        scope_pattern: targetScope.trim() || '/*',
      });
      setTargetName('');
      setTargetUrl('');
      await syncLive(apiBaseUrl);
      notify('Target registered as PENDING. Explicit authorization is required before scanning.');
    } catch (err) {
      notify(`Target rejected: ${(err as Error).message}`, 'error');
    }
  };

  const handleToggleAuth = async (targetId: number, status: 'AUTHORIZED' | 'REVOKED') => {
    if (!isAuthenticated) {
      notify('Sign in via Profile and Settings to manage target authorization.', 'error');
      return;
    }
    try {
      await webqilaApi.updateTargetAuthorization(apiBaseUrl, targetId, status);
      await syncLive(apiBaseUrl);
    } catch (err) {
      notify(`Update failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleDeleteTarget = async (targetId: number) => {
    if (!isAuthenticated) {
      notify('Sign in via Profile and Settings to delete targets.', 'error');
      return;
    }
    try {
      await webqilaApi.deleteTarget(apiBaseUrl, targetId);
      await syncLive(apiBaseUrl);
    } catch (err) {
      notify(`Delete failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleLaunchScan = async () => {
    if (!isAuthenticated) {
      notify('Sign in via Profile and Settings to queue a scan.', 'error');
      return;
    }
    if (enabledChecks.length === 0) {
      notify('Select at least one WebQila check category.', 'error');
      return;
    }
    const target = targets.find((t) => t.target_id === scanTargetId);
    if (!target || target.authorization_status !== 'AUTHORIZED') {
      notify('Only AUTHORIZED targets can be scanned. Authorize the target first.', 'error');
      return;
    }
    const requiresAck = scanProfile !== 'PASSIVE' || scanEngine !== 'webqila';
    if (requiresAck && !scanAck) {
      notify('Confirm authorization and scope before queuing an active or multi-engine scan.', 'error');
      return;
    }
    try {
      const res = await webqilaApi.launchScan(apiBaseUrl, {
        target_id: target.target_id,
        scan_profile: scanProfile,
        engine: scanEngine,
        enabled_checks: enabledChecks,
        max_pages: Math.max(1, Math.min(500, Number(scanMaxPages) || 50)),
        max_depth: Math.max(0, Math.min(8, Number(scanMaxDepth) || 3)),
        timeout_sec: Math.max(2, Math.min(60, Number(scanTimeoutSec) || 10)),
        auth_bearer_token: scanAuthBearer.trim() || undefined,
        auth_cookie_header: scanAuthCookie.trim() || undefined,
      });
      // Clear ephemeral auth inputs from React state immediately after submission
      setScanAuthBearer('');
      setScanAuthCookie('');
      setScanAck(false);
      await syncLive(apiBaseUrl);
      navigate('scan-history');
      notify(`Queued scan #${res.scan_id} via ${res.engine ?? scanEngine} (${res.scan_status}).`);
    } catch (err) {
      notify(`Scan rejected: ${(err as Error).message}`, 'error');
    }
  };

  const handleCancelScan = async (scanId: number) => {
    if (!isAuthenticated) return;
    try {
      await webqilaApi.cancelScan(apiBaseUrl, scanId);
      await syncLive(apiBaseUrl);
      notify(`Scan #${scanId} cancelled.`);
    } catch (err) {
      notify(`Cancel failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleUpdateVulnStatus = async (vulnId: number, status: VulnStatus) => {
    if (!isAuthenticated) return;
    try {
      await webqilaApi.updateVulnerabilityStatus(apiBaseUrl, vulnId, status);
      await syncLive(apiBaseUrl);
    } catch (err) {
      notify(`Status update failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleCreateTask = async (vuln: VulnerabilityRecord) => {
    if (!isAuthenticated) return;
    const priority = vuln.severity === 'CRITICAL' ? 'CRITICAL' : vuln.severity === 'HIGH' ? 'HIGH' : 'MEDIUM';
    const title = `Fix: ${vuln.title.slice(0, 56)}`;
    try {
      await webqilaApi.createRemediation(apiBaseUrl, {
        vulnerability_id: vuln.vulnerability_id,
        title,
        priority,
        due_date: undefined,
      });
      await syncLive(apiBaseUrl);
    } catch (err) {
      notify(`Task creation failed: ${(err as Error).message}`, 'error');
    }
  };

  const handleRetest = async (vulnId: number, taskId: number | null, outcome: 'FIXED' | 'STILL_VULNERABLE') => {
    if (!isAuthenticated) return;
    try {
      await webqilaApi.recordRetest(apiBaseUrl, vulnId, {
        task_id: taskId,
        outcome,
        notes: outcome === 'FIXED' ? 'Verified fixed.' : 'Still reproducible.',
      });
      await syncLive(apiBaseUrl);
    } catch (err) {
      notify(`Retest failed: ${(err as Error).message}`, 'error');
    }
  };

  const activeNavLabel = NAV_ITEMS.find((n) => n.id === page)?.label ?? 'Dashboard';
  const authorizedTargets = targets.filter((t) => t.authorization_status === 'AUTHORIZED');

  const navigate = (dest: NavPage) => {
    setNotice(null);
    setPage(dest);
    setViewMode('user');
    pushPath(dest === 'dashboard' ? '/' : `/${dest}`);
    setMobileNavOpen(false);
  };

  const openAdmin = (dest: AdminNavPage = 'admin-dashboard') => {
    setNotice(null);
    setAdminAuthError(null);
    setAdminPage(dest);
    setViewMode('admin');
    pushPath(ADMIN_PAGE_TO_PATH[dest]);
    setMobileNavOpen(false);
  };

  const backToUser = () => {
    setNotice(null);
    setAdminAuthError(null);
    setViewMode('user');
    pushPath(page === 'dashboard' ? '/' : `/${page}`);
  };

  const sidebarContent = (
    <div className="h-full flex flex-col bg-[#171717] border-r border-[#2b2b2b]">
      <div className="px-5 py-5 border-b border-[#2b2b2b] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <WebQilaLogo size={34} />
          <div className="min-w-0">
            <div className="text-base font-bold tracking-tight text-white truncate">WebQila</div>
            <p className="text-[11px] text-[#A1A1AA] leading-tight truncate">Your Fortress. Your Protection.</p>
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
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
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

      <div className="px-3 py-3 border-t border-[#2b2b2b] space-y-2.5">
        {currentUser?.is_platform_admin && (
          <button
            onClick={() => openAdmin('admin-dashboard')}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4 shrink-0" />
            Admin Panel
          </button>
        )}
        <div className="px-1 text-[11px] text-[#8F8F8F] truncate">
          {currentUser ? currentUser.full_name : 'Not signed in'}
        </div>
      </div>
    </div>
  );

  // Separate /admin route — protected server-side on every /api/v1/admin/* endpoint.
  if (viewMode === 'admin') {
    if (currentUser?.is_platform_admin) {
      return (
        <AdminPanel
          apiBaseUrl={apiBaseUrl}
          currentUser={currentUser}
          organizations={orgs}
          initialPage={adminPage}
          onPageChange={(next) => {
            setAdminPage(next);
            pushPath(ADMIN_PAGE_TO_PATH[next]);
          }}
          onBackToUser={backToUser}
        />
      );
    }
    return (
      <AdminAccessGate
        apiBaseUrl={apiBaseUrl}
        onApiBaseUrlChange={setApiBaseUrl}
        currentUser={currentUser}
        onLogin={handleAdminGateLogin}
        onSignOut={handleSignOut}
        onBackToUser={backToUser}
        error={adminAuthError}
      />
    );
  }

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
              WebQila <span className="mx-1.5">/</span>{' '}
              <span className="text-white font-medium">{activeNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {isAuthenticated && (
              <button
                onClick={() => void syncLive(apiBaseUrl)}
                disabled={syncing}
                title="Refresh from backend"
                className="p-1.5 text-[#B3B3B3] hover:text-white border border-[#323232] bg-[#242424] rounded-md cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
              </button>
            )}
            <button
              onClick={() => navigate(isAuthenticated ? 'new-scan' : 'settings')}
              className="px-3.5 py-1.5 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {isAuthenticated ? 'New Scan' : 'Sign In'}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 md:p-6 max-w-[1200px] w-full mx-auto space-y-6">
          {!isAuthenticated && page !== 'settings' && (
            <div className="px-4 py-2.5 text-xs bg-[#242424] border border-[#323232] text-[#D4D4D4] rounded-md flex flex-wrap items-center justify-between gap-3">
              <span>
                Connect to your WebQila FastAPI backend to register an account, add authorized targets, and run scans.
              </span>
              <button
                onClick={() => navigate('settings')}
                className="text-[#FACC15] font-medium hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Sign In / Register
              </button>
            </div>
          )}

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

          {/* 1. Dashboard */}
          {page === 'dashboard' && (
            <OverviewView
              targets={targets}
              scans={scans}
              vulnerabilities={vulnerabilities}
              isAuthenticated={isAuthenticated}
              onNavigate={navigate}
            />
          )}

          {/* 2. My Targets */}
          {page === 'targets' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">My Targets</h1>
                <p className="mt-1 text-sm text-[#B3B3B3]">
                  Only explicitly authorized targets can be scanned. Loopback, private IPs, URL credentials, and cloud metadata endpoints are blocked by policy.
                </p>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg p-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-3 items-end">
                <div className="lg:col-span-3">
                  <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Target Name</label>
                  <input
                    value={targetName}
                    onChange={(e) => setTargetName(e.target.value)}
                    placeholder="My Staging App"
                    disabled={!isAuthenticated}
                    className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                  />
                </div>
                <div className="lg:col-span-4">
                  <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Base URL</label>
                  <input
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder="https://app.example.com"
                    disabled={!isAuthenticated}
                    className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                  />
                </div>
                <div className="lg:col-span-2">
                  <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Environment</label>
                  <select
                    value={targetEnv}
                    onChange={(e) => setTargetEnv(e.target.value as TargetRecord['environment'])}
                    disabled={!isAuthenticated}
                    className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                  >
                    <option value="LAB">LAB</option>
                    <option value="DEVELOPMENT">DEVELOPMENT</option>
                    <option value="STAGING">STAGING</option>
                    <option value="PRODUCTION">PRODUCTION</option>
                  </select>
                </div>
                <div className="lg:col-span-1">
                  <label className="block text-xs font-medium text-[#B3B3B3] mb-1">Scope</label>
                  <input
                    value={targetScope}
                    onChange={(e) => setTargetScope(e.target.value)}
                    disabled={!isAuthenticated}
                    className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                  />
                </div>
                <div className="lg:col-span-2">
                  <button
                    onClick={() => void handleAddTarget()}
                    disabled={!isAuthenticated}
                    className="w-full px-4 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors whitespace-nowrap disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    Add Target
                  </button>
                </div>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                      <tr>
                        <th className="text-left font-medium px-5 py-3">Target</th>
                        <th className="text-left font-medium px-4 py-3">Environment</th>
                        <th className="text-left font-medium px-4 py-3">Authorization</th>
                        <th className="text-right font-medium px-4 py-3">Rate Cap</th>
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
                          <td className="px-4 py-3 text-[#B3B3B3]">{t.environment}</td>
                          <td className="px-4 py-3 font-medium">
                            <span
                              className={
                                t.authorization_status === 'AUTHORIZED'
                                  ? 'text-emerald-400'
                                  : t.authorization_status === 'REVOKED'
                                    ? 'text-red-400'
                                    : 'text-[#FACC15]'
                              }
                            >
                              {t.authorization_status}
                            </span>
                          </td>
                          <td className="px-4 py-3 text-right font-mono text-[#B3B3B3] tabular-nums">
                            {t.max_requests_per_sec} rps
                          </td>
                          <td className="px-5 py-3 text-right space-x-3 whitespace-nowrap">
                            {t.authorization_status !== 'AUTHORIZED' ? (
                              <button
                                onClick={() => void handleToggleAuth(t.target_id, 'AUTHORIZED')}
                                className="text-emerald-400 font-medium hover:underline cursor-pointer"
                              >
                                Authorize
                              </button>
                            ) : (
                              <button
                                onClick={() => void handleToggleAuth(t.target_id, 'REVOKED')}
                                className="text-[#FACC15] font-medium hover:underline cursor-pointer"
                              >
                                Revoke
                              </button>
                            )}
                            <button
                              onClick={() => void handleDeleteTarget(t.target_id)}
                              className="text-red-400 font-medium hover:underline cursor-pointer"
                            >
                              Delete
                            </button>
                          </td>
                        </tr>
                      ))}
                      {targets.length === 0 && (
                        <tr>
                          <td colSpan={5} className="px-5 py-8 text-center text-[#8F8F8F]">
                            {isAuthenticated
                              ? 'No targets registered yet. Use the form above to add your first authorized target.'
                              : 'Sign in via Profile and Settings to view and manage your targets.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* 3. New Scan */}
          {page === 'new-scan' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">New Scan</h1>
                <p className="mt-1 text-sm text-[#B3B3B3]">
                  Select an authorized target and choose which WebQila checks to run.
                </p>
              </div>

              <div className="bg-[#242424] border border-[#323232] rounded-lg p-6 space-y-6">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">Authorized Target</label>
                    <select
                      value={scanTargetId}
                      onChange={(e) => setScanTargetId(Number(e.target.value))}
                      disabled={!isAuthenticated || authorizedTargets.length === 0}
                      className="w-full px-3 py-2.5 text-sm bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    >
                      {authorizedTargets.length === 0 && (
                        <option value={0}>No authorized targets available</option>
                      )}
                      {authorizedTargets.map((t) => (
                        <option key={t.target_id} value={t.target_id}>
                          {t.target_name} ({t.normalized_host})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">Scan Profile</label>
                    <select
                      value={scanProfile}
                      onChange={(e) => setScanProfile(e.target.value as ScanRecord['scan_profile'])}
                      disabled={!isAuthenticated}
                      className="w-full px-3 py-2.5 text-sm bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    >
                      <option value="PASSIVE">PASSIVE</option>
                      <option value="SAFE_ACTIVE">SAFE_ACTIVE</option>
                      <option value="STANDARD">STANDARD</option>
                      <option value="RETEST">RETEST</option>
                      <option value="FULL">FULL</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">Scan Engine</label>
                    <select
                      value={scanEngine}
                      onChange={(e) => setScanEngine(e.target.value as ScanEngine)}
                      disabled={!isAuthenticated}
                      className="w-full px-3 py-2.5 text-sm bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    >
                      <option value="webqila">WebQila Native Engine</option>
                      <option value="zap">OWASP ZAP Adapter (optional external)</option>
                      <option value="nuclei">ProjectDiscovery Nuclei Adapter (optional external)</option>
                      <option value="combined">Combined (Native + Available External Engines)</option>
                    </select>
                  </div>
                </div>

                {engineStatuses.length > 0 && (
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[11px]">
                    {engineStatuses.map((eng) => (
                      <div key={eng.engine} className="px-3 py-2 rounded-md bg-[#171717] border border-[#323232]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-white truncate">{eng.name}</span>
                          <span className={eng.available ? 'text-emerald-400 font-mono' : 'text-[#8F8F8F] font-mono'}>
                            {eng.status}
                          </span>
                        </div>
                        <p className="mt-1 text-[#8F8F8F] leading-snug">{eng.details}</p>
                      </div>
                    ))}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">Max Pages (1–500)</label>
                    <input
                      type="number"
                      min={1}
                      max={500}
                      value={scanMaxPages}
                      onChange={(e) => setScanMaxPages(Number(e.target.value))}
                      disabled={!isAuthenticated}
                      className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">Crawl Depth (0–8)</label>
                    <input
                      type="number"
                      min={0}
                      max={8}
                      value={scanMaxDepth}
                      onChange={(e) => setScanMaxDepth(Number(e.target.value))}
                      disabled={!isAuthenticated}
                      className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">Request Timeout (sec)</label>
                    <input
                      type="number"
                      min={2}
                      max={60}
                      value={scanTimeoutSec}
                      onChange={(e) => setScanTimeoutSec(Number(e.target.value))}
                      disabled={!isAuthenticated}
                      className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">
                      Optional Auth Bearer Token (memory-only)
                    </label>
                    <input
                      type="password"
                      value={scanAuthBearer}
                      onChange={(e) => setScanAuthBearer(e.target.value)}
                      placeholder="Never saved to DB or browser storage"
                      disabled={!isAuthenticated}
                      autoComplete="off"
                      className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1.5">
                      Optional Session Cookie Header (memory-only)
                    </label>
                    <input
                      type="password"
                      value={scanAuthCookie}
                      onChange={(e) => setScanAuthCookie(e.target.value)}
                      placeholder="session=..."
                      disabled={!isAuthenticated}
                      autoComplete="off"
                      className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] disabled:opacity-50 focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>
                </div>

                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-4">
                    <p className="text-xs font-semibold text-white">Security Checks ({enabledChecks.length}/9)</p>
                    <div className="flex items-center gap-3 text-xs">
                      <button
                        onClick={() => setEnabledChecks(CHECK_CATEGORIES.map((c) => c.id))}
                        className="text-[#FACC15] hover:underline cursor-pointer"
                      >
                        Select all
                      </button>
                      <button
                        onClick={() => setEnabledChecks([])}
                        className="text-[#B3B3B3] hover:text-white hover:underline cursor-pointer"
                      >
                        Clear
                      </button>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {CHECK_CATEGORIES.map((cat) => {
                      const checked = enabledChecks.includes(cat.id);
                      return (
                        <label
                          key={cat.id}
                          className={`p-3.5 rounded-md border flex items-start gap-3 cursor-pointer transition-colors ${
                            checked
                              ? 'bg-[#2f2b16] border-[#FACC15]/70'
                              : 'bg-[#171717] border-[#323232] hover:border-[#4b4b4b]'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleCheck(cat.id)}
                            className="mt-0.5 accent-[#FACC15]"
                          />
                          <div className="min-w-0">
                            <p className="text-xs font-medium text-white">{cat.label}</p>
                            <p className="mt-0.5 text-[11px] text-[#8F8F8F] leading-snug">{cat.description}</p>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>

                {(scanProfile !== 'PASSIVE' || scanEngine !== 'webqila') && (
                  <label className="p-3.5 rounded-md border border-[#FACC15]/40 bg-[#2f2b16]/60 flex items-start gap-3 text-xs text-[#F5F5F5] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={scanAck}
                      onChange={(e) => setScanAck(e.target.checked)}
                      className="mt-0.5 accent-[#FACC15]"
                    />
                    <span>
                      I confirm I have explicit written authorization to scan this target within the configured scope and rate limits.
                    </span>
                  </label>
                )}

                <div className="pt-2 border-t border-[#323232] flex flex-wrap items-center justify-between gap-4">
                  <p className="text-xs text-[#8F8F8F]">
                    {isAuthenticated
                      ? 'Queues a real non-destructive background scan via the FastAPI backend.'
                      : 'Sign in via Profile and Settings to queue scans against authorized targets.'}
                  </p>
                  <button
                    onClick={() => void handleLaunchScan()}
                    disabled={!isAuthenticated || authorizedTargets.length === 0}
                    className="px-5 py-2.5 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    Queue Scan
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* 4. Scan History */}
          {page === 'scan-history' && (() => {
            const q = scanSearch.trim().toLowerCase();
            const filteredScans = scans.filter((s) => {
              if (scanStatusFilter !== 'ALL' && s.scan_status !== scanStatusFilter) return false;
              if (q && !s.target_name.toLowerCase().includes(q) && !s.scan_profile.toLowerCase().includes(q) && !String(s.scan_id).includes(q)) {
                return false;
              }
              return true;
            });
            return (
              <div className="space-y-6">
                <div className="border-b border-[#323232] pb-5 flex flex-wrap items-end justify-between gap-4">
                  <div>
                    <h1 className="text-2xl font-semibold tracking-tight text-white">Scan History</h1>
                    <p className="mt-1 text-sm text-[#B3B3B3]">
                      Chronological log of WebQila scan runs stored in the backend database.
                    </p>
                  </div>
                  <button
                    onClick={() => navigate('new-scan')}
                    className="px-4 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    New Scan
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <input
                    value={scanSearch}
                    onChange={(e) => setScanSearch(e.target.value)}
                    placeholder="Filter by target, profile, or scan ID..."
                    className="flex-1 min-w-[220px] px-3 py-2 text-xs bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] focus:outline-none focus:border-[#FACC15]"
                  />
                  <select
                    value={scanStatusFilter}
                    onChange={(e) => setScanStatusFilter(e.target.value)}
                    className="px-3 py-2 text-xs bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                  >
                    <option value="ALL">All Statuses</option>
                    <option value="QUEUED">QUEUED</option>
                    <option value="RUNNING">RUNNING</option>
                    <option value="COMPLETED">COMPLETED</option>
                    <option value="FAILED">FAILED</option>
                    <option value="CANCELLED">CANCELLED</option>
                  </select>
                </div>

                <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                        <tr>
                          <th className="text-left font-medium px-5 py-3">Scan ID</th>
                          <th className="text-left font-medium px-4 py-3">Target</th>
                          <th className="text-left font-medium px-4 py-3">Profile &amp; Checks</th>
                          <th className="text-left font-medium px-4 py-3">Status &amp; Progress</th>
                          <th className="text-right font-medium px-4 py-3">Findings</th>
                          <th className="text-right font-medium px-4 py-3">Duration</th>
                          <th className="text-right font-medium px-5 py-3">Queued / Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#323232] text-xs">
                        {filteredScans.map((s) => {
                          const active = s.scan_status === 'RUNNING' || s.scan_status === 'QUEUED';
                          return (
                            <tr key={s.scan_id} className="hover:bg-[#2a2a2a]">
                              <td className="px-5 py-3 font-mono text-[#B3B3B3] tabular-nums">#{s.scan_id}</td>
                              <td className="px-4 py-3 font-medium text-white">{s.target_name}</td>
                              <td className="px-4 py-3">
                                <p className="text-[#F5F5F5]">
                                  {s.scan_profile} · {s.enabled_checks.length} checks
                                </p>
                                <p className="text-[11px] text-[#8F8F8F] truncate max-w-[240px]">
                                  {s.enabled_checks.map((c) => CATEGORY_LABEL[c] ?? c).join(', ')}
                                </p>
                              </td>
                              <td className="px-4 py-3 font-medium">
                                <div className="space-y-1 min-w-[115px]">
                                  <span
                                    className={
                                      s.scan_status === 'COMPLETED'
                                        ? 'text-emerald-400'
                                        : s.scan_status === 'FAILED'
                                          ? 'text-red-400'
                                          : s.scan_status === 'CANCELLED'
                                            ? 'text-[#8F8F8F]'
                                            : 'text-[#FACC15]'
                                    }
                                  >
                                    {s.scan_status}
                                    {active && ` · ${s.progress_percent}%`}
                                  </span>
                                  {active && (
                                    <div className="h-1 w-24 bg-[#171717] rounded-sm overflow-hidden">
                                      <div
                                        className="h-full bg-[#FACC15]"
                                        style={{ width: `${Math.max(4, Math.min(100, s.progress_percent))}%` }}
                                      />
                                    </div>
                                  )}
                                </div>
                              </td>
                              <td className="px-4 py-3 text-right font-mono text-white tabular-nums">{s.vulns_found}</td>
                              <td className="px-4 py-3 text-right font-mono text-[#B3B3B3] tabular-nums">
                                {s.duration_seconds !== null ? `${s.duration_seconds}s` : '—'}
                              </td>
                              <td className="px-5 py-3 text-right whitespace-nowrap">
                                {active ? (
                                  <button
                                    onClick={() => void handleCancelScan(s.scan_id)}
                                    className="text-red-400 font-medium hover:underline cursor-pointer"
                                  >
                                    Cancel
                                  </button>
                                ) : (
                                  <span className="font-mono text-[#8F8F8F] tabular-nums">{s.queued_at}</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                        {filteredScans.length === 0 && (
                          <tr>
                            <td colSpan={7} className="px-5 py-8 text-center text-[#8F8F8F]">
                              {!isAuthenticated
                                ? 'Sign in via Profile and Settings to view scan history.'
                                : scans.length === 0
                                  ? 'No scan runs recorded yet.'
                                  : 'No scans match the selected filter.'}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            );
          })()}

          {/* 5. Vulnerabilities */}
          {page === 'vulnerabilities' && (
            <FindingsView
              vulnerabilities={vulnerabilities}
              tasks={tasks}
              onUpdateStatus={(id, status) => void handleUpdateVulnStatus(id, status)}
              onCreateTask={(v) => void handleCreateTask(v)}
              onRetest={(vid, tid, outcome) => void handleRetest(vid, tid, outcome)}
            />
          )}

          {/* 6. Reports */}
          {page === 'reports' && (
            <ReportsView
              isAuthenticated={isAuthenticated}
              onExecuteReport={handleExecuteReport}
            />
          )}

          {/* 7. Profile and Settings */}
          {page === 'settings' && (
            <div className="space-y-6">
              <div className="border-b border-[#323232] pb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-white">Profile and Settings</h1>
                <p className="mt-1 text-sm text-[#A1A1AA]">
                  Connect to your WebQila FastAPI backend, manage your account session, and review security policies.
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
                <section className="bg-[#242424] border border-[#323232] rounded-lg p-5 space-y-4">
                  <div className="flex items-center gap-3">
                    <WebQilaLogo size={36} />
                    <div>
                      <h2 className="text-sm font-semibold text-white">WebQila Account &amp; Backend Connection</h2>
                      <p className="text-[11px] text-[#A1A1AA]">Your Website. Your Fortress. Your Protection.</p>
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-[#B3B3B3] mb-1">FastAPI Base URL</label>
                    <input
                      value={apiBaseUrl}
                      onChange={(e) => setApiBaseUrl(e.target.value)}
                      className="w-full px-3 py-2 text-sm font-mono bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                    />
                  </div>

                  {currentUser ? (
                    <div className="pt-3 border-t border-[#323232] flex items-center justify-between gap-3 text-xs">
                      <div>
                        <p className="font-medium text-white">{currentUser.full_name}</p>
                        <p className="text-[#8F8F8F]">{currentUser.email}</p>
                        <p className="mt-0.5 text-[11px] text-[#FACC15]">
                          {currentUser.is_platform_admin ? 'Platform Administrator' : 'Standard User'}
                        </p>
                      </div>
                      <button
                        onClick={handleSignOut}
                        className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-300 border border-red-900/70 rounded-md hover:bg-red-950/50 cursor-pointer"
                      >
                        <LogOut className="w-3.5 h-3.5" /> Sign Out
                      </button>
                    </div>
                  ) : (
                    <form onSubmit={(e) => void handleAuthSubmit(e)} className="pt-3 border-t border-[#323232] space-y-3">
                      <div className="flex items-center gap-4 text-xs">
                        <button
                          type="button"
                          onClick={() => setAuthMode('login')}
                          className={authMode === 'login' ? 'text-[#FACC15] font-semibold cursor-pointer' : 'text-[#8F8F8F] hover:text-white cursor-pointer'}
                        >
                          Sign In
                        </button>
                        <button
                          type="button"
                          onClick={() => setAuthMode('register')}
                          className={authMode === 'register' ? 'text-[#FACC15] font-semibold cursor-pointer' : 'text-[#8F8F8F] hover:text-white cursor-pointer'}
                        >
                          Create Account
                        </button>
                      </div>
                      {authMode === 'register' && (
                        <input
                          value={authName}
                          onChange={(e) => setAuthName(e.target.value)}
                          placeholder="Full name"
                          required
                          className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] focus:outline-none focus:border-[#FACC15]"
                        />
                      )}
                      <input
                        type="email"
                        value={authEmail}
                        onChange={(e) => setAuthEmail(e.target.value)}
                        placeholder="Email address"
                        required
                        className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] focus:outline-none focus:border-[#FACC15]"
                      />
                      <input
                        type="password"
                        value={authPassword}
                        onChange={(e) => setAuthPassword(e.target.value)}
                        placeholder="Password (min 8 chars)"
                        minLength={8}
                        required
                        className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] focus:outline-none focus:border-[#FACC15]"
                      />
                      <button
                        type="submit"
                        disabled={authBusy}
                        className="px-4 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors disabled:opacity-60 cursor-pointer"
                      >
                        {authBusy ? 'Connecting…' : authMode === 'login' ? 'Sign In' : 'Create Account'}
                      </button>
                      <p className="text-[11px] text-[#8F8F8F]">
                        Session tokens stay strictly in memory and are cleared on sign-out or reload. New accounts always receive the least-privilege VIEWER role.
                      </p>
                    </form>
                  )}
                </section>

                <section className="bg-[#242424] border border-[#323232] rounded-lg p-5 space-y-4">
                  <h2 className="text-sm font-semibold text-white">Security Policy &amp; Account Activity</h2>
                  <ul className="divide-y divide-[#323232] text-xs">
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">SSRF &amp; redirect protections</span>
                      <span className="text-emerald-400 font-medium">Enabled</span>
                    </li>
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">Private IP scanning in production</span>
                      <span className="text-[#FACC15] font-medium">Blocked by policy</span>
                    </li>
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">Database requirement (production)</span>
                      <span className="text-[#F5F5F5] font-medium">OCI MySQL HeatWave + TLS</span>
                    </li>
                    <li className="py-2.5 flex justify-between gap-4">
                      <span className="text-[#B3B3B3]">Admin Panel route</span>
                      <span className="font-mono text-[#FACC15]">/admin</span>
                    </li>
                  </ul>

                  <div className="pt-2 border-t border-[#323232]">
                    <p className="text-xs font-semibold text-white mb-2">
                      Recent Audit Events ({isAuthenticated ? auditLogs.length : 0})
                    </p>
                    <ul className="divide-y divide-[#323232] text-[11px]">
                      {auditLogs.slice(0, 5).map((log) => (
                        <li key={log.audit_log_id} className="py-2 flex items-center justify-between gap-3">
                          <span className="text-[#F5F5F5] truncate">
                            {log.action_type} · {log.actor_name}
                          </span>
                          <span className="font-mono text-[#8F8F8F] shrink-0 tabular-nums">{log.created_at}</span>
                        </li>
                      ))}
                      {auditLogs.length === 0 && (
                        <li className="py-2 text-[#8F8F8F]">
                          {isAuthenticated
                            ? 'No audit events recorded for this account yet.'
                            : 'Sign in to view account audit events.'}
                        </li>
                      )}
                    </ul>
                  </div>
                </section>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
