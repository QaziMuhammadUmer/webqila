import { useEffect, useState } from 'react';
import { REPORT_KEY_BY_ID, type ReportApiResponse } from '../services/api';
import { WebQilaLogo } from './WebQilaLogo';

interface ReportsProps {
  isAuthenticated: boolean;
  onExecuteReport: (reportKey: string) => Promise<ReportApiResponse>;
}

const REPORT_CATALOG: { id: number; title: string; sql: string }[] = [
  {
    id: 1,
    title: 'Total scans per target',
    sql: 'SELECT t.target_name, t.environment, COUNT(s.scan_id) AS total_scans FROM targets t LEFT JOIN scans s ON s.target_id = t.target_id GROUP BY t.target_id, t.target_name, t.environment ORDER BY total_scans DESC;',
  },
  {
    id: 2,
    title: 'Vulnerabilities by severity',
    sql: "SELECT severity, COUNT(*) AS vuln_count FROM vulnerabilities GROUP BY severity ORDER BY FIELD(severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO');",
  },
  {
    id: 3,
    title: 'Vulnerabilities by category',
    sql: 'SELECT st.category, COUNT(v.vulnerability_id) AS vuln_count FROM vulnerabilities v INNER JOIN scan_tests st ON st.test_id = v.test_id GROUP BY st.category ORDER BY vuln_count DESC;',
  },
  {
    id: 4,
    title: 'Critical & High open vulnerabilities',
    sql: "SELECT t.target_name, v.title, v.severity, v.status, e.normalized_path FROM vulnerabilities v INNER JOIN targets t ON t.target_id = v.target_id LEFT JOIN endpoints e ON e.endpoint_id = v.endpoint_id WHERE v.severity IN ('CRITICAL','HIGH') AND v.status NOT IN ('FIXED','FALSE_POSITIVE','ACCEPTED_RISK');",
  },
  {
    id: 5,
    title: 'Most vulnerable endpoints',
    sql: 'SELECT e.http_method, e.normalized_path, COUNT(v.vulnerability_id) AS vuln_count FROM endpoints e INNER JOIN vulnerabilities v ON v.endpoint_id = e.endpoint_id GROUP BY e.endpoint_id, e.http_method, e.normalized_path ORDER BY vuln_count DESC LIMIT 10;',
  },
  {
    id: 6,
    title: 'Authorized targets without completed scans',
    sql: "SELECT t.target_name, t.base_url, t.environment FROM targets t WHERE t.authorization_status = 'AUTHORIZED' AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.target_id = t.target_id AND s.scan_status = 'COMPLETED');",
  },
  {
    id: 7,
    title: 'Open remediation tasks',
    sql: "SELECT rt.task_id, rt.title, rt.priority, rt.task_status, rt.due_date FROM remediation_tasks rt WHERE rt.task_status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST');",
  },
  {
    id: 8,
    title: 'Average scan duration by profile',
    sql: "SELECT scan_profile, COUNT(*) AS completed_scans, ROUND(AVG(duration_seconds), 1) AS avg_duration_sec FROM v_scan_summary WHERE scan_status = 'COMPLETED' GROUP BY scan_profile;",
  },
  {
    id: 9,
    title: 'Fixed vs unresolved vulnerabilities by target',
    sql: "SELECT t.target_name, SUM(CASE WHEN v.status='FIXED' THEN 1 ELSE 0 END) AS fixed_count, SUM(CASE WHEN v.status NOT IN ('FIXED','FALSE_POSITIVE','ACCEPTED_RISK') THEN 1 ELSE 0 END) AS unresolved_count FROM targets t LEFT JOIN vulnerabilities v ON v.target_id = t.target_id GROUP BY t.target_id, t.target_name;",
  },
  {
    id: 10,
    title: 'Monthly scan activity',
    sql: "SELECT DATE_FORMAT(queued_at, '%Y-%m') AS scan_month, COUNT(*) AS total_scans, SUM(scan_status='COMPLETED') AS completed_scans, SUM(scan_status='FAILED') AS failed_scans FROM scans GROUP BY scan_month ORDER BY scan_month ASC;",
  },
];

export function ReportsView({ isAuthenticated, onExecuteReport }: ReportsProps) {
  const [selectedId, setSelectedId] = useState<number>(1);
  const [result, setResult] = useState<ReportApiResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!isAuthenticated) {
      setResult(null);
      setError(null);
      return;
    }
    const key = REPORT_KEY_BY_ID[selectedId];
    if (!key) return;
    let activeFlag = true;
    setLoading(true);
    setError(null);
    onExecuteReport(key)
      .then((res) => {
        if (activeFlag) setResult(res);
      })
      .catch((err: Error) => {
        if (activeFlag) {
          setResult(null);
          setError(err.message);
        }
      })
      .finally(() => {
        if (activeFlag) setLoading(false);
      });
    return () => {
      activeFlag = false;
    };
  }, [isAuthenticated, selectedId, onExecuteReport]);

  const active = REPORT_CATALOG.find((r) => r.id === selectedId) ?? REPORT_CATALOG[0];
  const headers = result && result.rows.length > 0 ? Object.keys(result.rows[0]) : [];

  const handleExportCsv = () => {
    if (!result || result.rows.length === 0 || headers.length === 0) return;
    const csvCell = (val: string | number | null | undefined): string => {
      const raw = val === null || val === undefined ? '' : String(val);
      // Mitigate spreadsheet formula injection on exported cells
      const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const lines = [
      headers.map((h) => csvCell(h)).join(','),
      ...result.rows.map((row) => headers.map((h) => csvCell(row[h])).join(',')),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `webqila-${result.report}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-[#323232] pb-5 flex flex-wrap items-end justify-between gap-4">
        <div className="flex items-center gap-3">
          <WebQilaLogo size={30} />
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-white">Reports</h1>
            <p className="mt-0.5 text-sm text-[#A1A1AA]">
              WebQila analytical SQL reports executed directly against your backend database.
            </p>
          </div>
        </div>
        <button
          onClick={() => window.print()}
          className="print:hidden px-3.5 py-2 text-xs font-medium text-[#F5F5F5] bg-[#242424] hover:bg-[#2e2e2e] border border-[#323232] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Print / Save PDF
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
        <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
          <div className="px-4 py-3 bg-[#171717] border-b border-[#323232] text-xs font-medium text-[#B3B3B3]">
            Report List
          </div>
          <ul className="divide-y divide-[#323232]">
            {REPORT_CATALOG.map((r) => (
              <li key={r.id}>
                <button
                  onClick={() => setSelectedId(r.id)}
                  className={`w-full text-left px-4 py-2.5 text-xs transition-colors flex items-start gap-2.5 cursor-pointer ${
                    selectedId === r.id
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

        <div className="lg:col-span-2 space-y-4">
          <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#323232] flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">
                {String(active.id).padStart(2, '0')}. {active.title}
              </h2>
              <div className="flex items-center gap-3">
                <span className="text-xs font-mono text-[#8F8F8F] tabular-nums">
                  {loading ? 'Running…' : isAuthenticated ? `${result?.row_count ?? 0} row(s)` : '—'}
                </span>
                {isAuthenticated && result && result.rows.length > 0 && (
                  <button
                    onClick={handleExportCsv}
                    className="px-2.5 py-1 text-[11px] font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded transition-colors whitespace-nowrap cursor-pointer"
                  >
                    Export CSV
                  </button>
                )}
              </div>
            </div>
            {error && (
              <div className="px-5 py-3 bg-red-950/50 border-b border-red-900 text-xs text-red-300">
                Query failed: {error}
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                {headers.length > 0 && (
                  <thead className="bg-[#171717] border-b border-[#323232] text-xs text-[#B3B3B3]">
                    <tr>
                      {headers.map((h) => (
                        <th key={h} className="text-left font-medium px-5 py-2.5">
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                )}
                <tbody className="divide-y divide-[#323232] text-xs">
                  {!isAuthenticated ? (
                    <tr>
                      <td className="px-5 py-8 text-[#8F8F8F] text-center">
                        Sign in via Profile and Settings to run reports against the backend database.
                      </td>
                    </tr>
                  ) : loading ? (
                    <tr>
                      <td className="px-5 py-8 text-[#8F8F8F] text-center">
                        Executing report against backend database…
                      </td>
                    </tr>
                  ) : !result || result.rows.length === 0 ? (
                    <tr>
                      <td className="px-5 py-8 text-[#8F8F8F] text-center">
                        No matching rows found in the database for this report.
                      </td>
                    </tr>
                  ) : (
                    result.rows.map((row, idx) => (
                      <tr key={idx} className="hover:bg-[#2a2a2a]">
                        {headers.map((h) => (
                          <td key={h} className="px-5 py-2.5 text-[#F5F5F5] font-mono tabular-nums">
                            {String(row[h] ?? '—')}
                          </td>
                        ))}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="bg-[#242424] border border-[#323232] rounded-lg overflow-hidden">
            <div className="px-5 py-2.5 bg-[#171717] border-b border-[#323232] text-xs font-medium text-[#B3B3B3]">
              SQL Definition (MySQL HeatWave Compatible)
            </div>
            <pre className="p-4 text-xs font-mono text-[#D4D4D4] overflow-x-auto whitespace-pre-wrap leading-relaxed">
              {active.sql}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
