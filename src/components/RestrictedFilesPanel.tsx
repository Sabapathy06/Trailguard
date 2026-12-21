import React, { useCallback, useEffect, useState } from 'react';
import { FileCaptureRecord, SystemStatus } from '../types/soc';
import { fetchFileCapturesApi } from '../services/trailguardApi';
import { formatDisplayTimestamp } from '../utils/socAnalytics';

interface RestrictedFilesPanelProps {
  systemStatus: SystemStatus;
}

function verdictPillClass(verdict: FileCaptureRecord['verdict']): string {
  switch (verdict) {
    case 'malicious':
      return 'bg-severity-critical/15 text-severity-critical';
    case 'suspicious':
      return 'bg-severity-high/15 text-severity-high';
    default:
      return 'bg-status-operational/15 text-status-operational';
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const RestrictedFilesPanel: React.FC<RestrictedFilesPanelProps> = ({ systemStatus }) => {
  const isConnected = systemStatus.connectionState === 'connected';
  const [records, setRecords] = useState<FileCaptureRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [unsupported, setUnsupported] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadCaptures = useCallback(async () => {
    if (!isConnected) {
      setRecords([]);
      return;
    }
    setLoading(true);
    setError(null);
    const res = await fetchFileCapturesApi(50);
    setLoading(false);
    if (res.statusCode === 404) {
      setUnsupported(true);
      setRecords([]);
      return;
    }
    setUnsupported(false);
    if (res.error) {
      setError(res.error);
      return;
    }
    setRecords(res.data);
  }, [isConnected]);

  useEffect(() => {
    void loadCaptures();
  }, [loadCaptures]);

  const maliciousCount = records.filter((r) => r.verdict === 'malicious').length;
  const suspiciousCount = records.filter((r) => r.verdict === 'suspicious').length;
  const quarantinedCount = records.filter((r) => r.quarantined).length;

  return (
    <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-[16px] font-semibold text-text-primary">
            Restricted Folder File Captures &amp; Static Analysis
          </h2>
          <p className="text-[12px] text-text-secondary mt-0.5">
            Automatically catches new files dropped into monitored folders, computes SHA-256, checks real file headers for disguised executables, scans entropy &amp; indicators, and flags risky payloads without running them.
          </p>
        </div>
        <button
          type="button"
          disabled={!isConnected || loading || unsupported}
          onClick={() => void loadCaptures()}
          className="px-3 py-1.5 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover font-mono text-[11px] font-semibold text-text-primary transition-colors self-start sm:self-auto shrink-0 disabled:opacity-50"
        >
          {loading ? 'Refreshing...' : 'Refresh Captures'}
        </button>
      </div>

      {!isConnected ? (
        <div className="p-3.5 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
          Connect to your FastAPI backend to inspect caught files from restricted folders.
        </div>
      ) : unsupported ? (
        <div className="p-3.5 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
          Deploy the latest backend to enable /api/files/captures and /api/files/analyze-capture.
        </div>
      ) : error ? (
        <div className="p-3.5 rounded-lg bg-severity-critical/10 border border-severity-critical/30 font-mono text-[11px] text-severity-critical">
          Failed to load file captures: {error}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="font-mono text-[10px] text-text-muted uppercase">Total Caught</div>
              <div className="font-mono text-[20px] font-bold text-primary tabular-nums">{records.length}</div>
            </div>
            <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="font-mono text-[10px] text-text-muted uppercase">Malicious</div>
              <div className="font-mono text-[20px] font-bold text-severity-critical tabular-nums">{maliciousCount}</div>
            </div>
            <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="font-mono text-[10px] text-text-muted uppercase">Suspicious</div>
              <div className="font-mono text-[20px] font-bold text-severity-high tabular-nums">{suspiciousCount}</div>
            </div>
            <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="font-mono text-[10px] text-text-muted uppercase">Quarantined</div>
              <div className="font-mono text-[20px] font-bold text-severity-medium tabular-nums">{quarantinedCount}</div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-border-subtle/60">
            <table className="w-full text-left text-[12px]">
              <thead>
                <tr className="bg-surface-container-low font-mono text-[11px] text-text-muted uppercase">
                  <th className="py-2.5 px-3">File</th>
                  <th className="py-2.5 px-3">Host</th>
                  <th className="py-2.5 px-3">Detected Type</th>
                  <th className="py-2.5 px-3">Risk</th>
                  <th className="py-2.5 px-3">Verdict</th>
                  <th className="py-2.5 px-3">Findings</th>
                  <th className="py-2.5 px-3 text-right">Captured</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle/50 font-mono text-[11px]">
                {records.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-6 px-3 text-center text-text-muted">
                      No restricted folder files captured yet. Run docs/active-response/watch-restricted-folder.ps1 on your PC to catch &amp; analyze new files automatically.
                    </td>
                  </tr>
                ) : (
                  records.map((rec) => (
                    <tr key={rec.capture_id} className="hover:bg-surface-hover/50">
                      <td className="py-2.5 px-3">
                        <div className="text-text-primary font-semibold">{rec.file_name}</div>
                        <div className="text-[10px] text-text-muted">
                          {formatBytes(rec.size_bytes)} · sha256:{rec.sha256.slice(0, 14)}…
                          {rec.quarantined ? ' · QUARANTINED' : ''}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-text-secondary">{rec.host}</td>
                      <td className="py-2.5 px-3 text-text-secondary">{rec.detected_type}</td>
                      <td className="py-2.5 px-3 font-bold tabular-nums text-text-primary">{rec.risk_score}/100</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded uppercase text-[10px] font-semibold ${verdictPillClass(rec.verdict)}`}>
                          {rec.verdict}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 font-sans text-[12px] text-text-secondary max-w-[340px]">
                        {rec.findings[0] || 'No indicators'}
                        {rec.findings.length > 1 ? ` (+${rec.findings.length - 1} more)` : ''}
                      </td>
                      <td className="py-2.5 px-3 text-right text-text-muted whitespace-nowrap">
                        {formatDisplayTimestamp(rec.captured_at)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
