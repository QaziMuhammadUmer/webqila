import {
  CATEGORY_LABEL,
  type NavPage,
  type ScanRecord,
  type Severity,
  type TargetRecord,
  type VulnerabilityRecord,
} from '../types/webqila';
import { WebQilaLogo } from './WebQilaLogo';

interface OverviewProps {
  targets: TargetRecord[];
  scans: ScanRecord[];
  vulnerabilities: VulnerabilityRecord[];
  isAuthenticated: boolean;
  onNavigate: (page: NavPage) => void;
}

const SEV_BAR_COLOR: Record<Severity, string> = {
  CRITICAL: '#EF4444',
  HIGH: '#F97316',
  MEDIUM: '#FACC15',
  LOW: '#9CA3AF',
  INFO: '#6B7280',
};

const SEV_TEXT_COLOR: Record<Severity, string> = {
  CRITICAL: 'text-red-400',
  HIGH: 'text-orange-400',
  MEDIUM: 'text-[#FACC15]',
  LOW: 'text-[#B3B3B3]',
  INFO: 'text-[#8F8F8F]',
};

export function OverviewView({
  targets,
  scans,
  vulnerabilities,
  isAuthenticated,
  onNavigate,
}: OverviewProps) {
  const authorizedCount = targets.filter((t) => t.authorization_status === 'AUTHORIZED').length;
  const completedScans = scans.filter((s) => s.scan_status === 'COMPLETED').length;
  const runningScans = scans.filter(
    (s) => s.scan_status === 'RUNNING' || s.scan_status === 'QUEUED',
  ).length;
  const openVulns = vulnerabilities.filter(
    (v) => !['FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'].includes(v.status),
  );
  const criticalCount = openVulns.filter((v) => v.severity === 'CRITICAL').length;
  const highCount = openVulns.filter((v) => v.severity === 'HIGH').length;

  const sevCounts = (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const).map((sev) => {
    const count = openVulns.filter((v) => v.severity === sev).length;
    const pct = openVulns.length > 0 ? Math.round((count / openVulns.length) * 100) : 0;
    return { sev, count, pct };
  });
  const maxSev = Math.max(1, ...sevCounts.map((s) => s.count));

  const targetSummaries = targets.slice(0, 6).map((t) => {
    const tOpen = openVulns.filter((v) => v.target_id === t.target_id);
    return {
      target_id: t.target_id,
      target_name: t.target_name,
      environment: t.environment,
      authorization_status: t.authorization_status,
      open_count: tOpen.length,
      crit_high: tOpen.filter((v) => v.severity === 'CRITICAL' || v.severity === 'HIGH').length,
    };
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-[#323232] pb-5">
        <div className="flex items-center gap-3">
          <WebQilaLogo size={32} />
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-white">Dashboard</h1>
            <p className="mt-0.5 text-sm text-[#A1A1AA]">
              Your Website. Your Fortress. Your Protection.
            </p>
          </div>
        </div>
        <button
          onClick={() => onNavigate('new-scan')}
          className="px-4 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          New Scan
        </button>
      </div>

      {/* 6 Core User Dashboard KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        {[
          {
            label: 'Total Targets',
            value: isAuthenticated ? targets.length : '—',
            meta: isAuthenticated ? `${authorizedCount} authorized` : 'Not connected',
            tone: 'text-white',
          },
          {
            label: 'Total Scans',
            value: isAuthenticated ? scans.length : '—',
            meta: isAuthenticated ? 'Recorded runs' : 'Not connected',
            tone: 'text-white',
          },
          {
            label: 'Completed Scans',
            value: isAuthenticated ? completedScans : '—',
            meta: isAuthenticated ? 'Finished runs' : 'Not connected',
            tone: 'text-emerald-400',
          },
          {
            label: 'Running Scans',
            value: isAuthenticated ? runningScans : '—',
            meta: isAuthenticated ? 'Active / queued' : 'Not connected',
            tone: 'text-[#FACC15]',
          },
          {
            label: 'Critical Findings',
            value: isAuthenticated ? criticalCount : '—',
            meta: isAuthenticated ? 'Open severity' : 'Not connected',
            tone: 'text-red-400',
          },
          {
            label: 'High Findings',
            value: isAuthenticated ? highCount : '—',
            meta: isAuthenticated ? 'Open severity' : 'Not connected',
            tone: 'text-orange-400',
          },
        ].map((kpi) => (
          <div key={kpi.label} className="bg-[#242424] border border-[#323232] rounded-lg p-4">
            <p className="text-[11px] font-medium text-[#B3B3B3] truncate">{kpi.label}</p>
            <p className={`mt-2 text-2xl font-semibold font-mono tabular-nums ${kpi.tone}`}>
              {kpi.value}
            </p>
            <p className="mt-1 text-[11px] text-[#8F8F8F] truncate">{kpi.meta}</p>
          </div>
        ))}
      </div>

      {/* Severity Breakdown & Recent Findings */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-[#242424] border border-[#323232] rounded-lg p-5 space-y-4">
          <div className="flex items-baseline justify-between">
            <h2 className="text-sm font-semibold text-white">Open Vulnerabilities by Severity</h2>
            <span className="text-xs text-[#8F8F8F] font-mono tabular-nums">
              {isAuthenticated ? `${openVulns.length} open` : '—'}
            </span>
          </div>
          {!isAuthenticated ? (
            <p className="text-xs text-[#8F8F8F] py-6">
              Sign in via Profile and Settings to load vulnerability statistics from the backend database.
            </p>
          ) : (
            <div className="space-y-3">
              {sevCounts.map(({ sev, count, pct }) => (
                <div key={sev} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className={`font-medium ${SEV_TEXT_COLOR[sev]}`}>
                      {sev.charAt(0) + sev.slice(1).toLowerCase()}
                    </span>
                    <span className="font-mono text-[#F5F5F5] tabular-nums">
                      {count} <span className="text-[#8F8F8F]">({pct}%)</span>
                    </span>
                  </div>
                  <div className="h-1.5 w-full bg-[#171717] rounded-sm overflow-hidden">
                    <div
                      className="h-full rounded-sm"
                      style={{
                        width: `${(count / maxSev) * 100}%`,
                        backgroundColor: SEV_BAR_COLOR[sev],
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="bg-[#242424] border border-[#323232] rounded-lg p-5 space-y-4">
          <div className="flex items-baseline justify-between">
            <h2 className="text-sm font-semibold text-white">Recent Findings</h2>
            <button
              onClick={() => onNavigate('vulnerabilities')}
              className="text-xs font-medium text-[#FACC15] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              View all
            </button>
          </div>
          {!isAuthenticated ? (
            <p className="text-xs text-[#8F8F8F] py-6">
              No backend session active. Sign in to view findings stored in your database.
            </p>
          ) : vulnerabilities.length === 0 ? (
            <p className="text-xs text-[#8F8F8F] py-6">
              No vulnerabilities recorded yet. Launch a scan against an authorized target to populate findings.
            </p>
          ) : (
            <ul className="divide-y divide-[#323232] text-xs">
              {vulnerabilities.slice(0, 5).map((v) => (
                <li key={v.vulnerability_id} className="py-2.5 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-[#F5F5F5] font-medium truncate">{v.title}</p>
                    <p className="text-[11px] text-[#8F8F8F] truncate">
                      {v.target_name} · {CATEGORY_LABEL[v.category] ?? v.category}
                    </p>
                  </div>
                  <span className={`font-semibold shrink-0 ${SEV_TEXT_COLOR[v.severity]}`}>
                    {v.severity}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {/* Recent Scan Activity */}
      <section className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-[#323232] flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Recent Scan Activity</h2>
          <button
            onClick={() => onNavigate('scan-history')}
            className="text-xs font-medium text-[#FACC15] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
          >
            Scan History
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
              <tr>
                <th className="text-left font-medium px-5 py-3">Scan</th>
                <th className="text-left font-medium px-4 py-3">Target</th>
                <th className="text-left font-medium px-4 py-3">Profile</th>
                <th className="text-left font-medium px-4 py-3">Status</th>
                <th className="text-right font-medium px-4 py-3">Issues</th>
                <th className="text-right font-medium px-5 py-3">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#323232] text-xs">
              {scans.slice(0, 5).map((scan) => (
                <tr key={scan.scan_id} className="hover:bg-[#2a2a2a] transition-colors">
                  <td className="px-5 py-3 font-mono text-[#B3B3B3] tabular-nums">#{scan.scan_id}</td>
                  <td className="px-4 py-3 text-white font-medium">{scan.target_name}</td>
                  <td className="px-4 py-3 text-[#B3B3B3]">{scan.scan_profile}</td>
                  <td className="px-4 py-3 font-medium">
                    <div className="space-y-1 min-w-[110px]">
                      <span
                        className={
                          scan.scan_status === 'COMPLETED'
                            ? 'text-emerald-400'
                            : scan.scan_status === 'FAILED'
                              ? 'text-red-400'
                              : scan.scan_status === 'CANCELLED'
                                ? 'text-[#8F8F8F]'
                                : 'text-[#FACC15]'
                        }
                      >
                        {scan.scan_status}
                        {(scan.scan_status === 'RUNNING' || scan.scan_status === 'QUEUED') &&
                          ` · ${scan.progress_percent}%`}
                      </span>
                      {(scan.scan_status === 'RUNNING' || scan.scan_status === 'QUEUED') && (
                        <div className="h-1 w-24 bg-[#171717] rounded-sm overflow-hidden">
                          <div
                            className="h-full bg-[#FACC15]"
                            style={{ width: `${Math.max(4, Math.min(100, scan.progress_percent))}%` }}
                          />
                        </div>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-[#F5F5F5] tabular-nums">
                    {scan.vulns_found}
                  </td>
                  <td className="px-5 py-3 text-right font-mono text-[#B3B3B3] tabular-nums">
                    {scan.duration_seconds !== null ? `${scan.duration_seconds}s` : '—'}
                  </td>
                </tr>
              ))}
              {scans.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-[#8F8F8F]">
                    {isAuthenticated
                      ? 'No scans recorded yet. Add and authorize a target to launch your first scan.'
                      : 'Sign in via Profile and Settings to view scan activity from the backend.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Target Security Overview (100% live target & finding records) */}
      <section className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-[#323232] flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Target Security Overview</h2>
          <button
            onClick={() => onNavigate('targets')}
            className="text-xs font-medium text-[#FACC15] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
          >
            Manage targets
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
              <tr>
                <th className="text-left font-medium px-5 py-3">Target</th>
                <th className="text-left font-medium px-4 py-3">Environment</th>
                <th className="text-left font-medium px-4 py-3">Authorization</th>
                <th className="text-right font-medium px-4 py-3">Crit/High</th>
                <th className="text-right font-medium px-5 py-3">Open Findings</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#323232] text-xs">
              {targetSummaries.map((t) => (
                <tr key={t.target_id} className="hover:bg-[#2a2a2a] transition-colors">
                  <td className="px-5 py-3 font-medium text-white">{t.target_name}</td>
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
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-orange-400">
                    {t.crit_high}
                  </td>
                  <td className="px-5 py-3 text-right font-mono tabular-nums text-[#F5F5F5]">
                    {t.open_count}
                  </td>
                </tr>
              ))}
              {targetSummaries.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-5 py-8 text-center text-[#8F8F8F]">
                    {isAuthenticated
                      ? 'No targets registered yet. Add a target to monitor authorization and finding posture.'
                      : 'Sign in via Profile and Settings to view target security posture.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
