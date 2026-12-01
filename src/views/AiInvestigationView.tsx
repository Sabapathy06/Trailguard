import React, { useEffect, useState } from 'react';
import { FORENSIC_ARTIFACTS, INVESTIGATION_CASES } from '../data/mockSocData';
import {
  AlertEvent,
  InvestigationDossier,
  SystemStatus,
  ThreatAnalysis,
} from '../types/soc';

interface AiInvestigationViewProps {
  selectedEventId: string;
  alerts: AlertEvent[];
  systemStatus: SystemStatus;
  apiError?: string | null;
  onSelectEventId: (eventId: string) => void;
  onAnalyzeEvent: (eventId: string) => Promise<ThreatAnalysis>;
  onAnalystAction: (
    eventId: string,
    action: 'approve' | 'pcap' | 'escalate' | 'false_positive'
  ) => void;
  onRetry?: () => void;
}

export const AiInvestigationView: React.FC<AiInvestigationViewProps> = ({
  selectedEventId,
  alerts,
  systemStatus,
  apiError = null,
  onSelectEventId,
  onAnalyzeEvent,
  onAnalystAction,
  onRetry,
}) => {
  const [statusOverrides, setStatusOverrides] = useState<
    Record<string, InvestigationDossier['triageStatus']>
  >({});
  const [liveAnalyses, setLiveAnalyses] = useState<Record<string, ThreatAnalysis>>({});
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [rerunning, setRerunning] = useState(false);
  const [zoomArtifact, setZoomArtifact] = useState<(typeof FORENSIC_ARTIFACTS)[number] | null>(
    null
  );

  useEffect(() => {
    let active = true;
    if (!liveAnalyses[selectedEventId] && !INVESTIGATION_CASES[selectedEventId]) {
      setAnalyzing(true);
      onAnalyzeEvent(selectedEventId)
        .then((res) => {
          if (active) {
            setLiveAnalyses((prev) => ({ ...prev, [selectedEventId]: res }));
          }
        })
        .catch(() => {
          // handled gracefully by fallback
        })
        .finally(() => {
          if (active) setAnalyzing(false);
        });
    }
    return () => {
      active = false;
    };
  }, [selectedEventId, liveAnalyses, onAnalyzeEvent]);

  const fallbackAlert = alerts.find((a) => a.event_id === selectedEventId) ?? alerts[0];
  const baseDossier: InvestigationDossier =
    liveAnalyses[selectedEventId] ??
    INVESTIGATION_CASES[selectedEventId] ??
    (fallbackAlert
      ? {
          eventId: fallbackAlert.event_id,
          host: fallbackAlert.host,
          vpc: 'VPC-0994',
          severity: fallbackAlert.severity,
          triageStatus: 'UNCONFIRMED TRIAGE',
          triageStage: 'Triage Stage 1',
          deviationScore: fallbackAlert.anomalyScore,
          deviationSummary: `${fallbackAlert.anomalyLabel} — Statistical deviation from host baseline`,
          hypothesisTitle: `Potential ${fallbackAlert.event_type} (${fallbackAlert.tag})`,
          confidenceWeight: (fallbackAlert.anomalyScore / 100).toFixed(2),
          correlatedSensors: fallbackAlert.source_tool,
          isAiGenerated: true,
          dataOrigin: fallbackAlert.dataOrigin,
          modelName: 'TrailGuard-SecLLM-v2.4 (Sample)',
          analysisConfidence: Math.min(97, Math.max(76, fallbackAlert.anomalyScore - 3)),
          generatedAgo: 'Just now',
          tokensUsed: 286,
          narrativeParagraphs: [
            `At ${fallbackAlert.timestamp} UTC, sensor ${fallbackAlert.source_tool} recorded ${fallbackAlert.event_type.toLowerCase()} originating from ${fallbackAlert.attributes.originIp} targeting ${fallbackAlert.attributes.userTarget}.`,
            `${fallbackAlert.description}. Execution path (${fallbackAlert.attributes.spawnedChild}) produced an anomaly score of ${fallbackAlert.anomalyScore}/100 (unconfirmed).`,
          ],
          playbookActions: [
            {
              icon: 'lock_reset',
              title: `Propose Host Quarantine: ${fallbackAlert.hostKey}`,
              detail: `Stage isolation proposal for ${fallbackAlert.host} (Requires backend SOAR)`,
              accent: 'primary',
            },
            {
              icon: 'key_off',
              title: `Propose Credential Review: ${fallbackAlert.attributes.userTarget}`,
              detail: `Stage review for session ${fallbackAlert.attributes.sessionTty}`,
              accent: 'secondary',
            },
          ],
          telemetryRows: [
            {
              eventId: fallbackAlert.event_id,
              timestamp: fallbackAlert.timestamp.split(' ')[1] || fallbackAlert.timestamp,
              host: fallbackAlert.hostKey,
              sourceTool: fallbackAlert.source_tool,
              severity:
                fallbackAlert.severity === 'critical'
                  ? 'CRIT'
                  : fallbackAlert.severity === 'high'
                    ? 'HIGH'
                    : fallbackAlert.severity === 'medium'
                      ? 'MED'
                      : 'LOW',
              rawRef: `${fallbackAlert.raw_reference} · ${fallbackAlert.attributes.spawnedChild}`,
              highlight: true,
            },
          ],
          blastRadiusNodes: {
            originIp: fallbackAlert.attributes.originIp,
            originMeta: fallbackAlert.attributes.geoLocation,
            vector1Label: `${fallbackAlert.source_tool} Signal`,
            compromisedHost: fallbackAlert.host,
            compromisedMeta: fallbackAlert.event_type,
            vector2Label: 'Downstream Telemetry Probe',
            targetEndpoint: fallbackAlert.attributes.userTarget,
            targetStatus: 'Monitoring Active (No Auto-Block)',
          },
          mitrePhases: fallbackAlert.mitre.map((m, idx) => ({
            phase: `Phase 0${idx + 1}: ${m.tactic}`,
            code: m.id,
            title: m.technique,
            detail: m.detail,
            color: idx === 0 ? 'high' : 'critical',
          })),
        }
      : INVESTIGATION_CASES['EVT-92810-TG']);

  const currentStatus = statusOverrides[baseDossier.eventId] ?? baseDossier.triageStatus;

  const triggerAction = (
    action: 'approve' | 'pcap' | 'escalate' | 'false_positive',
    msg: string,
    nextStatus?: InvestigationDossier['triageStatus']
  ) => {
    if (nextStatus) {
      setStatusOverrides((prev) => ({ ...prev, [baseDossier.eventId]: nextStatus }));
    }
    setToastMsg(msg);
    onAnalystAction(baseDossier.eventId, action);
    setTimeout(() => setToastMsg(null), 4000);
  };

  const handleRerunCorrelation = async () => {
    setRerunning(true);
    try {
      const updated = await onAnalyzeEvent(baseDossier.eventId);
      setLiveAnalyses((prev) => ({ ...prev, [baseDossier.eventId]: updated }));
      setToastMsg(
        updated.dataOrigin === 'backend'
          ? `FastAPI AI analysis completed for ${baseDossier.eventId} (${updated.analysisConfidence}% confidence).`
          : `Sample AI synthesis refreshed for ${baseDossier.eventId} (FastAPI backend ${systemStatus.connectionState}).`
      );
    } finally {
      setRerunning(false);
      setTimeout(() => setToastMsg(null), 3500);
    }
  };

  const caseOptions = Array.from(
    new Set([...Object.keys(INVESTIGATION_CASES), ...alerts.map((a) => a.id)])
  );

  return (
    <div className="flex flex-col w-full px-6 py-5 gap-5 max-w-[1720px] mx-auto">
      {/* Header Block */}
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2">
            <span className="inline-block w-2 h-2 rounded-full bg-primary shadow-[0_0_8px_var(--tg-primary)]" />
            <span className="font-mono text-[10px] font-semibold text-text-muted tracking-widest uppercase">
              SECURITY OPERATIONS CENTER / COGNITIVE TRIAGE
            </span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            AI Threat Investigation & Evidence Analysis
          </h1>
          <p className="text-[14px] leading-[20px] text-text-secondary">
            Deep telemetry correlation, anomaly graph analysis, and AI-assisted triage.
          </p>
        </div>

        {/* Telemetry Model Indicators + Active Dossier Selector */}
        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative">
            <select
              aria-label="Select event dossier"
              value={baseDossier.eventId}
              onChange={(e) => onSelectEventId(e.target.value)}
              className="appearance-none pl-3 pr-8 py-1.5 rounded-full bg-surface-card border border-border-subtle font-mono text-[11px] text-primary font-semibold focus:outline-none cursor-pointer"
            >
              {caseOptions.map((id) => (
                <option key={id} value={id}>
                  Case: {id}
                </option>
              ))}
            </select>
            <span className="material-symbols-outlined pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-primary text-[15px]">
              expand_more
            </span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-surface-card text-text-secondary">
            <span className="material-symbols-outlined text-[14px] text-primary">psychology</span>
            <span className="font-mono text-[11px]">
              MODEL: <span className="text-text-primary">{baseDossier.modelName}</span>
            </span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-surface-card text-text-secondary">
            <span className="material-symbols-outlined text-[14px] text-secondary">insights</span>
            <span className="font-mono text-[11px]">
              ANALYSIS CONFIDENCE:{' '}
              <span className="text-secondary font-semibold tabular-nums">
                {baseDossier.analysisConfidence}%
              </span>
            </span>
          </div>

          <div
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-full ${
              systemStatus.connectionState === 'connected'
                ? 'bg-status-operational/10 text-status-operational'
                : 'bg-severity-medium/10 text-severity-medium'
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                systemStatus.connectionState === 'connected'
                  ? 'bg-status-operational animate-pulse'
                  : 'bg-severity-medium'
              }`}
            />
            <span className="font-mono text-[11px] uppercase">
              {baseDossier.dataOrigin === 'backend' && systemStatus.connectionState === 'connected'
                ? 'POST /api/events/{id}/analyze: LIVE'
                : 'Backend Disconnected · Demo Data'}
            </span>
          </div>
        </div>
      </div>

      {/* Special Security Banner */}
      <div className="relative overflow-hidden rounded-xl bg-surface-card p-3.5 shadow-md border border-severity-medium/25 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-start gap-3">
          <span className="material-symbols-outlined text-severity-medium text-[20px] shrink-0 mt-0.5">
            warning
          </span>
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-mono text-[11px] text-severity-medium font-semibold tracking-wider uppercase">
                AI HYPOTHESIS & CORRELATED SIGNAL
              </span>
              <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-severity-medium/10 text-severity-medium font-bold">
                NON-DETERMINISTIC
              </span>
              {analyzing && (
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-primary/15 text-primary font-semibold animate-pulse">
                  CORRELATING...
                </span>
              )}
            </div>
            <p className="text-[12px] text-text-secondary leading-relaxed">
              {apiError
                ? `FastAPI backend unavailable (${apiError}). Displaying demo/fallback hypothesis — requires analyst validation.`
                : 'Generated by TrailGuard ML Engine for triage context. Requires human analyst validation before active remediation or containment triggers are committed to firewalls/EDR agents.'}
            </p>
          </div>
        </div>
        {onRetry && (apiError || systemStatus.connectionState !== 'connected') && (
          <button
            type="button"
            onClick={onRetry}
            className="flex items-center gap-1 px-2.5 py-1 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors self-start sm:self-auto shrink-0"
          >
            <span className="material-symbols-outlined text-[14px]">refresh</span>
            <span>Retry API</span>
          </button>
        )}
      </div>

      {/* Main Workspace Split Canvas (8 cols / 4 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* LEFT / CENTER COLUMN (8 cols) */}
        <div className="lg:col-span-8 flex flex-col gap-5">
          {/* Target Anomaly Dossier */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2">
              <div className="flex items-center gap-2">
                <div className="w-7 h-7 rounded-lg bg-surface-container flex items-center justify-center text-primary">
                  <span className="material-symbols-outlined text-[16px]">fingerprint</span>
                </div>
                <div className="flex flex-col">
                  <span className="font-mono text-[13px] text-text-primary font-bold">
                    {baseDossier.eventId}
                  </span>
                  <span className="font-mono text-[11px] text-text-muted">
                    Host: {baseDossier.host} · {baseDossier.vpc}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-1.5 flex-wrap">
                <span
                  className={`px-2.5 py-1 rounded-full font-mono text-[11px] font-bold uppercase ${
                    baseDossier.severity === 'critical'
                      ? 'bg-severity-critical/15 text-severity-critical'
                      : baseDossier.severity === 'high'
                        ? 'bg-severity-high/15 text-severity-high'
                        : baseDossier.severity === 'medium'
                          ? 'bg-severity-medium/15 text-severity-medium'
                          : 'bg-severity-low/15 text-severity-low'
                  }`}
                >
                  SEVERITY: {baseDossier.severity}
                </span>
                <span
                  className={`px-2.5 py-1 rounded-full font-mono text-[11px] font-semibold tracking-wide ${
                    currentStatus === 'CONFIRMED THREAT'
                      ? 'bg-severity-critical/15 text-severity-critical'
                      : currentStatus === 'FALSE POSITIVE'
                        ? 'bg-severity-low/15 text-severity-low'
                        : 'bg-severity-high/15 text-severity-high'
                  }`}
                >
                  {currentStatus}
                </span>
                <span className="px-2.5 py-1 rounded-full bg-surface-container text-text-secondary font-mono text-[11px]">
                  {baseDossier.triageStage}
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 p-3 rounded-lg bg-surface-container-low">
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                    Anomaly Score (Not Confirmed Attack)
                  </span>
                  <span className="font-mono text-[11px] text-severity-high font-bold tabular-nums whitespace-nowrap shrink-0">
                    {baseDossier.deviationScore} / 100
                  </span>
                </div>
                <div className="w-full bg-surface-container-highest rounded-full h-1.5 overflow-hidden">
                  <div
                    className="bg-severity-high h-full rounded-full transition-all duration-300"
                    style={{ width: `${baseDossier.deviationScore}%` }}
                  />
                </div>
                <div className="flex items-center gap-1.5 mt-1">
                  <span className="inline-block w-1.5 h-1.5 rounded-full bg-severity-high shrink-0" />
                  <span className="font-mono text-[11px] text-text-secondary">
                    {baseDossier.deviationSummary}
                  </span>
                </div>
              </div>

              <div className="flex flex-col gap-1 md:pl-3">
                <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                  Rule Classification & Triage Hypothesis
                </span>
                <div className="flex items-center gap-1.5 mt-0.5">
                  <span className="material-symbols-outlined text-severity-critical text-[18px]">
                    gavel
                  </span>
                  <span className="text-[14px] font-semibold text-text-primary">
                    {baseDossier.hypothesisTitle}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-text-muted">
                  Confidence weight: {baseDossier.confidenceWeight} · Correlated across{' '}
                  {baseDossier.correlatedSensors}
                </span>
              </div>
            </div>
          </div>

          {/* AI-Generated Investigation Summary */}
          <div className="relative rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-md overflow-hidden">
            <div className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-primary via-secondary to-primary" />
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <div className="w-7 h-7 rounded-lg bg-primary/10 flex items-center justify-center text-primary">
                    <span className="material-symbols-outlined text-[16px]">auto_awesome</span>
                  </div>
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-mono text-[10px] text-primary font-bold tracking-widest uppercase">
                      AI-GENERATED EXPLANATION
                    </span>
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-primary/10 text-primary uppercase">
                      {baseDossier.isAiGenerated ? 'SecLLM Synthesis · Verify Evidence' : 'Analyst Note'}
                    </span>
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-surface-container text-severity-medium uppercase">
                      {baseDossier.dataOrigin === 'backend' ? 'Live API' : 'Demo Sample · Not Live'}
                    </span>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-[11px] text-text-muted">
                    Generated {baseDossier.generatedAgo} · {baseDossier.tokensUsed} tokens
                  </span>
                  <button
                    type="button"
                    onClick={handleRerunCorrelation}
                    className="flex items-center gap-1 px-2.5 py-1 rounded bg-surface-container-low hover:bg-surface-hover font-mono text-[11px] text-secondary transition-colors"
                  >
                    <span
                      className={`material-symbols-outlined text-[14px] ${
                        rerunning ? 'animate-spin' : ''
                      }`}
                    >
                      refresh
                    </span>
                    <span>{rerunning ? 'Correlating...' : 'Re-correlate'}</span>
                  </button>
                </div>
              </div>

              <div className="flex flex-col gap-2 text-text-secondary text-[14px] leading-relaxed bg-surface-container-lowest/50 p-3.5 rounded-lg">
                {baseDossier.narrativeParagraphs.map((para, idx) => (
                  <p key={idx}>{para}</p>
                ))}
              </div>

              <div className="flex flex-col gap-1.5">
                <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                  Recommended Analyst Playbook Actions
                </span>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1">
                  {baseDossier.playbookActions.map((act) => (
                    <button
                      key={act.title}
                      type="button"
                      onClick={() =>
                        triggerAction('approve', `Queued playbook action: ${act.title}`)
                      }
                      className="flex items-start gap-2.5 p-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover transition-colors text-left"
                    >
                      <span
                        className={`material-symbols-outlined text-[18px] shrink-0 mt-0.5 ${
                          act.accent === 'primary' ? 'text-primary' : 'text-secondary'
                        }`}
                      >
                        {act.icon}
                      </span>
                      <div className="flex flex-col">
                        <span className="text-[12px] font-semibold text-text-primary">
                          {act.title}
                        </span>
                        <span className="font-mono text-[11px] text-text-muted">{act.detail}</span>
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Supporting Forensic Evidence Table */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-text-secondary text-[18px]">
                  table_rows
                </span>
                <h2 className="text-[16px] font-semibold text-text-primary">
                  Normalized Event Telemetry
                </h2>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-text-muted text-[14px]">lock</span>
                <span className="font-mono text-[11px] text-text-muted">
                  Sanitized: PII & credentials redacted
                </span>
              </div>
            </div>

            <div className="overflow-x-auto rounded-lg bg-surface-container-low">
              <table className="w-full text-left text-[12px]">
                <thead>
                  <tr className="bg-surface-container text-text-muted font-mono text-[10px] font-semibold uppercase tracking-wider">
                    <th className="px-3 py-2">Event ID</th>
                    <th className="px-3 py-2">Timestamp (UTC)</th>
                    <th className="px-3 py-2">Host</th>
                    <th className="px-3 py-2">Source Tool</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Raw Reference</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-surface-container">
                  {baseDossier.telemetryRows.map((row) => (
                    <tr
                      key={row.eventId}
                      className={`hover:bg-surface-hover/50 transition-colors ${
                        row.highlight ? 'bg-severity-critical/5' : ''
                      }`}
                    >
                      <td className="px-3 py-2 font-mono text-[11px] text-text-primary whitespace-nowrap">
                        {row.eventId}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-text-secondary tabular-nums whitespace-nowrap">
                        {row.timestamp}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                        {row.host}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-secondary whitespace-nowrap">
                        {row.sourceTool}
                      </td>
                      <td className="px-3 py-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold ${
                            row.severity === 'CRIT'
                              ? 'bg-severity-critical/15 text-severity-critical'
                              : row.severity === 'HIGH'
                                ? 'bg-severity-high/15 text-severity-high'
                                : row.severity === 'MED'
                                  ? 'bg-severity-medium/10 text-severity-medium'
                                  : 'bg-severity-low/10 text-severity-low'
                          }`}
                        >
                          {row.severity}
                        </span>
                      </td>
                      <td
                        className={`px-3 py-2 font-mono text-[11px] truncate max-w-xs ${
                          row.highlight ? 'text-severity-critical font-medium' : 'text-text-muted'
                        }`}
                        title={row.rawRef}
                      >
                        {row.rawRef}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN: Threat Graph, MITRE Alignment & Actions (4 cols) */}
        <div className="lg:col-span-4 flex flex-col gap-5">
          {/* Blast Radius Map */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-secondary text-[18px]">hub</span>
                <h2 className="text-[16px] font-semibold text-text-primary">Blast Radius Map</h2>
              </div>
              <span className="px-2.5 py-1 rounded-full bg-surface-container font-mono text-[11px] text-text-secondary">
                3 Nodes Correlated
              </span>
            </div>

            <div className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-3 relative overflow-hidden">
              <div className="flex items-center gap-3 relative z-10">
                <div className="w-10 h-10 rounded-lg bg-severity-critical/10 flex items-center justify-center text-severity-critical shrink-0">
                  <span className="material-symbols-outlined text-[20px]">public</span>
                </div>
                <div className="flex flex-col min-w-0">
                  <span className="font-mono text-[10px] font-semibold text-severity-critical uppercase">
                    Originating IP
                  </span>
                  <span className="font-mono text-[11px] text-text-primary truncate">
                    {baseDossier.blastRadiusNodes.originIp}
                  </span>
                  <span className="font-mono text-[11px] text-text-muted truncate">
                    {baseDossier.blastRadiusNodes.originMeta}
                  </span>
                </div>
              </div>

              <div className="flex items-center pl-5 -my-1.5 relative z-0">
                <div className="h-7 w-0.5 bg-severity-high/40 flex items-center justify-center">
                  <span className="material-symbols-outlined text-severity-high text-[14px]">
                    arrow_downward
                  </span>
                </div>
                <span className="font-mono text-[11px] text-text-muted pl-4">
                  {baseDossier.blastRadiusNodes.vector1Label}
                </span>
              </div>

              <div className="flex items-center gap-3 relative z-10 bg-surface-card/80 p-2 rounded-lg">
                <div className="w-10 h-10 rounded-lg bg-severity-high/15 flex items-center justify-center text-severity-high shrink-0">
                  <span className="material-symbols-outlined text-[20px]">dns</span>
                </div>
                <div className="flex flex-col min-w-0">
                  <span className="font-mono text-[10px] font-semibold text-severity-high uppercase">
                    Compromised Host
                  </span>
                  <span className="font-mono text-[11px] text-text-primary font-bold truncate">
                    {baseDossier.blastRadiusNodes.compromisedHost}
                  </span>
                  <span className="font-mono text-[11px] text-text-muted truncate">
                    {baseDossier.blastRadiusNodes.compromisedMeta}
                  </span>
                </div>
              </div>

              <div className="flex items-center pl-5 -my-1.5 relative z-0">
                <div className="h-7 w-0.5 bg-primary/40 flex items-center justify-center">
                  <span className="material-symbols-outlined text-primary text-[14px]">
                    arrow_downward
                  </span>
                </div>
                <span className="font-mono text-[11px] text-primary pl-4">
                  {baseDossier.blastRadiusNodes.vector2Label}
                </span>
              </div>

              <div className="flex items-center gap-3 relative z-10">
                <div className="w-10 h-10 rounded-lg bg-primary/10 flex items-center justify-center text-primary shrink-0">
                  <span className="material-symbols-outlined text-[20px]">database</span>
                </div>
                <div className="flex flex-col min-w-0">
                  <span className="font-mono text-[10px] font-semibold text-primary uppercase">
                    Target Endpoint
                  </span>
                  <span className="font-mono text-[11px] text-text-primary truncate">
                    {baseDossier.blastRadiusNodes.targetEndpoint}
                  </span>
                  <span className="font-mono text-[11px] text-status-operational truncate">
                    {baseDossier.blastRadiusNodes.targetStatus}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* MITRE ATT&CK Matrix Alignment Card */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-primary text-[18px]">
                  grid_view
                </span>
                <h2 className="text-[16px] font-semibold text-text-primary">
                  MITRE ATT&CK Alignment
                </h2>
              </div>
              <span className="font-mono text-[11px] text-text-muted">v14.1</span>
            </div>

            <div className="flex flex-col gap-2">
              {baseDossier.mitrePhases.map((item) => (
                <div
                  key={item.code}
                  className="p-2.5 rounded-lg bg-surface-container-low flex flex-col gap-1"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                      {item.phase}
                    </span>
                    <span
                      className={`font-mono text-[11px] font-bold ${
                        item.color === 'critical'
                          ? 'text-severity-critical'
                          : item.color === 'high'
                            ? 'text-severity-high'
                            : 'text-secondary'
                      }`}
                    >
                      {item.code}
                    </span>
                  </div>
                  <span className="text-[12px] text-text-primary font-medium">{item.title}</span>
                  <span className="font-mono text-[11px] text-text-muted">{item.detail}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Analyst Action Center & Decision Controls */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <span className="material-symbols-outlined text-primary text-[18px]">
                verified_user
              </span>
              <h2 className="text-[16px] font-semibold text-text-primary">Analyst Actions</h2>
            </div>

            <div className="flex flex-col gap-2">
              <button
                type="button"
                onClick={() =>
                  triggerAction(
                    'approve',
                    'Hypothesis confirmed. Case locked & routed to Incident Response.',
                    'CONFIRMED THREAT'
                  )
                }
                className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-primary hover:bg-secondary text-surface-container-lowest text-[13px] font-semibold transition-all"
              >
                <span className="material-symbols-outlined text-[18px]">check_circle</span>
                <span>Approve Hypothesis & Lock Case</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  triggerAction(
                    'pcap',
                    `PCAP sensor collection triggered for ${baseDossier.host} (15 min window).`
                  )
                }
                className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-text-primary text-[13px] transition-colors"
              >
                <span className="material-symbols-outlined text-secondary text-[18px]">
                  download_for_offline
                </span>
                <span>Request Deeper Packet Capture (PCAP)</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  triggerAction(
                    'escalate',
                    'Dispatched high-priority PagerDuty signal to Tier 2 Lead.',
                    'ESCALATED TIER 2'
                  )
                }
                className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-text-primary text-[13px] transition-colors"
              >
                <span className="material-symbols-outlined text-severity-medium text-[18px]">
                  arrow_upward
                </span>
                <span>Escalate to Tier 2 Lead</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  triggerAction(
                    'false_positive',
                    'Marked as potential false positive. Sent to model fine-tuning queue.',
                    'FALSE POSITIVE'
                  )
                }
                className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-text-muted hover:text-severity-critical text-[13px] transition-colors"
              >
                <span className="material-symbols-outlined text-[18px]">cancel</span>
                <span>Flag as False Positive</span>
              </button>
            </div>

            {toastMsg && (
              <div className="flex items-center gap-2 p-2.5 rounded-lg bg-status-operational/10 text-status-operational">
                <span className="material-symbols-outlined text-[16px] shrink-0">task_alt</span>
                <span className="font-mono text-[11px]">{toastMsg}</span>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Forensic Snapshot Gallery Section */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3 mt-1">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="material-symbols-outlined text-primary text-[18px]">photo_camera</span>
            <h2 className="text-[16px] font-semibold text-text-primary">
              Captured Artifact Scans & Machine Memory Telemetry
            </h2>
          </div>
          <span className="font-mono text-[11px] text-text-muted">
            Kernel Dump Diffs · 2 Artifacts Staged
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {FORENSIC_ARTIFACTS.map((art) => (
            <button
              key={art.id}
              type="button"
              onClick={() => setZoomArtifact(art)}
              className="group relative rounded-xl overflow-hidden bg-surface-container-low text-left focus-visible:outline-2 focus-visible:outline-primary"
            >
              <img
                src={art.imageSrc}
                alt={art.alt}
                referrerPolicy="no-referrer"
                className="w-full h-52 object-cover opacity-85 group-hover:opacity-100 group-hover:scale-[1.02] transition-all duration-300"
              />
              <div className="absolute inset-0 bg-gradient-to-t from-surface-card via-surface-card/35 to-transparent" />
              <div className="absolute bottom-0 inset-x-0 p-3.5 flex flex-col">
                <div className="flex items-center justify-between">
                  <span
                    className={`font-mono text-[11px] font-bold ${
                      art.accent === 'primary' ? 'text-primary' : 'text-secondary'
                    }`}
                  >
                    {art.filename}
                  </span>
                  <span className="font-mono text-[10px] text-text-muted">{art.size}</span>
                </div>
                <span className="text-[12px] text-text-secondary truncate">{art.caption}</span>
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Forensic Artifact Lightbox Modal */}
      {zoomArtifact && (
        <div
          className="fixed inset-0 z-50 bg-black/80 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setZoomArtifact(null)}
        >
          <div
            className="w-full max-w-4xl rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-4 py-3 bg-surface-container-low border-b border-border-subtle">
              <div className="flex items-center gap-3">
                <span className="font-mono text-[12px] text-primary font-bold">
                  {zoomArtifact.filename}
                </span>
                <span className="font-mono text-[11px] text-text-muted">
                  SHA256: {zoomArtifact.sha256}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setZoomArtifact(null)}
                className="p-1 rounded text-text-muted hover:text-text-primary"
              >
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>
            <img
              src={zoomArtifact.imageSrc}
              alt={zoomArtifact.alt}
              referrerPolicy="no-referrer"
              className="w-full max-h-[70vh] object-contain bg-surface-container-lowest"
            />
            <div className="px-4 py-2.5 bg-surface-container-low text-[12px] text-text-secondary flex items-center justify-between">
              <span>{zoomArtifact.caption}</span>
              <span className="font-mono text-[11px] text-text-muted">{zoomArtifact.size}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
