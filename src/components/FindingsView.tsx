import { useState } from 'react';
import { Search } from 'lucide-react';
import {
  CATEGORY_LABEL,
  CHECK_CATEGORIES,
  type CheckCategory,
  type RemediationTaskRecord,
  type Severity,
  type VulnerabilityRecord,
  type VulnStatus,
} from '../types/webqila';

interface FindingsProps {
  vulnerabilities: VulnerabilityRecord[];
  tasks: RemediationTaskRecord[];
  onUpdateStatus: (vulnId: number, status: VulnStatus) => void;
  onCreateTask: (vuln: VulnerabilityRecord) => void;
  onRetest: (vulnId: number, taskId: number | null, outcome: 'FIXED' | 'STILL_VULNERABLE') => void;
}

const SEV_COLOR: Record<Severity, string> = {
  CRITICAL: 'text-red-400',
  HIGH: 'text-orange-400',
  MEDIUM: 'text-[#FACC15]',
  LOW: 'text-[#B3B3B3]',
  INFO: 'text-[#8F8F8F]',
};

export function FindingsView({
  vulnerabilities,
  tasks,
  onUpdateStatus,
  onCreateTask,
  onRetest,
}: FindingsProps) {
  const [sevFilter, setSevFilter] = useState<'ALL' | Severity>('ALL');
  const [catFilter, setCatFilter] = useState<'ALL' | CheckCategory>('ALL');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<number>(vulnerabilities[0]?.vulnerability_id ?? 1);

  const filtered = vulnerabilities.filter((v) => {
    if (sevFilter !== 'ALL' && v.severity !== sevFilter) return false;
    if (catFilter !== 'ALL' && v.category !== catFilter) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      return (
        v.title.toLowerCase().includes(q) ||
        v.endpoint.toLowerCase().includes(q) ||
        v.target_name.toLowerCase().includes(q) ||
        v.detector_code.toLowerCase().includes(q) ||
        (v.cwe ?? '').toLowerCase().includes(q) ||
        (v.detection_engine ?? '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  const active = filtered.find((v) => v.vulnerability_id === selectedId) ?? filtered[0] ?? null;
  const linkedTask = active ? tasks.find((t) => t.vulnerability_id === active.vulnerability_id) ?? null : null;

  return (
    <div className="space-y-6">
      <div className="border-b border-[#323232] pb-5">
        <h1 className="text-2xl font-semibold tracking-tight text-white">Vulnerabilities</h1>
        <p className="mt-1 text-sm text-[#A1A1AA]">
          Review WebQila findings, inspect sanitized HTTP evidence, and track remediation status.
        </p>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px] max-w-sm">
          <Search className="w-4 h-4 text-[#8F8F8F] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search title, target, endpoint, or code..."
            className="w-full pl-9 pr-3 py-2 text-sm bg-[#242424] border border-[#323232] rounded-md text-white placeholder-[#8F8F8F] focus:outline-none focus:border-[#FACC15]"
          />
        </div>
        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value as 'ALL' | Severity)}
          className="px-3 py-2 text-sm bg-[#242424] border border-[#323232] rounded-md text-[#F5F5F5] focus:outline-none focus:border-[#FACC15]"
        >
          <option value="ALL">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <select
          value={catFilter}
          onChange={(e) => setCatFilter(e.target.value as 'ALL' | CheckCategory)}
          className="px-3 py-2 text-sm bg-[#242424] border border-[#323232] rounded-md text-[#F5F5F5] focus:outline-none focus:border-[#FACC15]"
        >
          <option value="ALL">All categories</option>
          {CHECK_CATEGORIES.map((c) => (
            <option key={c.id} value={c.id}>{c.label}</option>
          ))}
        </select>
        <span className="text-xs text-[#8F8F8F] font-mono tabular-nums">{filtered.length} result(s)</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Table */}
        <div className="lg:col-span-7 bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                <tr>
                  <th className="text-left font-medium px-4 py-3">Vulnerability</th>
                  <th className="text-left font-medium px-3 py-3">Severity</th>
                  <th className="text-left font-medium px-3 py-3">Status</th>
                  <th className="text-right font-medium px-4 py-3">Hits</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#323232] text-xs">
                {filtered.map((v) => (
                  <tr
                    key={v.vulnerability_id}
                    onClick={() => setSelectedId(v.vulnerability_id)}
                    className={`cursor-pointer transition-colors ${
                      active?.vulnerability_id === v.vulnerability_id
                        ? 'bg-[#2f2b16]'
                        : 'hover:bg-[#2a2a2a]'
                    }`}
                  >
                    <td className="px-4 py-3">
                      <p className="font-medium text-white leading-snug">{v.title}</p>
                      <p className="mt-0.5 text-[11px] font-mono text-[#8F8F8F] truncate max-w-[300px]">
                        {v.target_name} · {v.endpoint}
                        {v.detection_engine ? ` · ${v.detection_engine}` : ''}
                      </p>
                    </td>
                    <td className={`px-3 py-3 font-semibold ${SEV_COLOR[v.severity]}`}>{v.severity}</td>
                    <td className="px-3 py-3 text-[#B3B3B3]">{v.status}</td>
                    <td className="px-4 py-3 text-right font-mono text-[#F5F5F5] tabular-nums">{v.occurrence_count}</td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-sm text-[#8F8F8F]">
                      No vulnerabilities match your current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Detail Panel */}
        <div className="lg:col-span-5 bg-[#242424] border border-[#323232] rounded-lg p-5 space-y-5">
          {!active ? (
            <p className="text-sm text-[#8F8F8F]">Select a vulnerability to view evidence and remediation details.</p>
          ) : (
            <>
              <div>
                <p className="text-xs text-[#8F8F8F] font-mono">
                  #{active.vulnerability_id} · {active.detector_code} · {CATEGORY_LABEL[active.category]}
                </p>
                <h2 className="mt-1.5 text-base font-semibold text-white leading-snug">{active.title}</h2>
                <p className="mt-2 text-xs text-[#B3B3B3] leading-relaxed">{active.description}</p>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 border-y border-[#323232] py-3 text-xs">
                <div>
                  <span className="text-[#8F8F8F] block">Severity</span>
                  <span className={`font-semibold ${SEV_COLOR[active.severity]}`}>{active.severity}</span>
                </div>
                <div>
                  <span className="text-[#8F8F8F] block">Confidence</span>
                  <span className="font-mono text-white tabular-nums">{Math.round(active.confidence_score * 100)}%</span>
                </div>
                <div>
                  <span className="text-[#8F8F8F] block">Last Seen</span>
                  <span className="font-mono text-white tabular-nums">{active.last_detected_at}</span>
                </div>
                <div>
                  <span className="text-[#8F8F8F] block">Verification</span>
                  <span className="font-medium text-white">{active.verification_status ?? 'SUSPECTED'}</span>
                </div>
                <div>
                  <span className="text-[#8F8F8F] block">Engine</span>
                  <span className="font-mono text-[#FACC15]">{active.detection_engine ?? 'webqila'}</span>
                </div>
                <div>
                  <span className="text-[#8F8F8F] block">CWE</span>
                  <span className="font-mono text-white">{active.cwe ?? 'CWE-0'}</span>
                </div>
              </div>
              {active.owasp_category && (
                <p className="text-[11px] text-[#8F8F8F] font-mono">OWASP: {active.owasp_category}</p>
              )}

              <div className="space-y-2">
                <p className="text-xs font-semibold text-white">Status &amp; Remediation</p>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={active.status}
                    onChange={(e) => onUpdateStatus(active.vulnerability_id, e.target.value as VulnStatus)}
                    className="px-2.5 py-2 text-xs bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                  >
                    <option value="OPEN">OPEN</option>
                    <option value="IN_PROGRESS">IN_PROGRESS</option>
                    <option value="PENDING_RETEST">PENDING_RETEST</option>
                    <option value="FIXED">FIXED</option>
                    <option value="REOPENED">REOPENED</option>
                    <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
                    <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                  </select>
                  {!linkedTask && (
                    <button
                      onClick={() => onCreateTask(active)}
                      className="px-3.5 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Create Fix Task
                    </button>
                  )}
                </div>
                {linkedTask && (
                  <div className="pt-2 flex flex-wrap items-center justify-between gap-2 text-xs border-t border-[#323232]">
                    <span className="text-[#B3B3B3]">
                      Task: <span className="text-white">{linkedTask.title}</span> ({linkedTask.task_status})
                    </span>
                    <div className="flex items-center gap-3">
                      <button
                        onClick={() => onRetest(active.vulnerability_id, linkedTask.task_id, 'FIXED')}
                        className="text-emerald-400 hover:underline font-medium cursor-pointer"
                      >
                        Mark Fixed
                      </button>
                      <button
                        onClick={() => onRetest(active.vulnerability_id, linkedTask.task_id, 'STILL_VULNERABLE')}
                        className="text-red-400 hover:underline font-medium cursor-pointer"
                      >
                        Still Vulnerable
                      </button>
                    </div>
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <p className="text-xs font-semibold text-white">Evidence ({active.evidence.length})</p>
                {active.evidence.map((ev) => (
                  <div key={ev.evidence_id} className="bg-[#171717] border border-[#323232] rounded-md overflow-hidden">
                    <div className="px-3 py-1.5 border-b border-[#323232] text-[11px] text-[#B3B3B3] flex justify-between">
                      <span>{ev.title}</span>
                      <span className="font-mono text-[#8F8F8F]">{ev.evidence_type}</span>
                    </div>
                    <pre className="p-3 text-[11px] font-mono text-[#F5F5F5] overflow-x-auto whitespace-pre-wrap">
                      {ev.content_sanitized}
                    </pre>
                  </div>
                ))}
              </div>

              <div className="pt-3 border-t border-[#323232] text-xs">
                <p className="font-semibold text-white">Recommended Fix</p>
                <p className="mt-1 text-[#B3B3B3] leading-relaxed">{active.remediation_guidance}</p>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
