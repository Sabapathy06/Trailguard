import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FORENSIC_ARTIFACTS, INVESTIGATION_CASES } from '../data/mockSocData';
import {
  AlertEvent,
  InvestigationDossier,
  SystemStatus,
  ThreatAnalysis,
} from '../types/soc';
import { pruneStaleInvestigationCache } from '../utils/socAnalytics';

interface AiInvestigationViewProps {
  selectedEventId: string;
  alerts: AlertEvent[];
  systemStatus: SystemStatus;
  isLoading?: boolean;
  apiError?: string | null;
  onSelectEventId: (eventId: string) => void;
  onAnalyzeEvent: (eventId: string) => Promise<ThreatAnalysis>;
  onAnalystAction: (
    eventId: string,
    action: 'approve' | 'pcap' | 'escalate' | 'false_positive'
  ) => void;
  onNavigateAlerts?: () => void;
  onRetry?: () => void;
  authSupported?: boolean;
  canMutateBackend?: boolean;
  onOpenAuth?: () => void;
}

export const AiInvestigationView: React.FC<AiInvestigationViewProps> = ({
  selectedEventId,
  alerts,
  systemStatus,
  isLoading = false,
  apiError = null,
  onSelectEventId,
  onAnalyzeEvent,
  onAnalystAction,
  onNavigateAlerts,
  onRetry,
  authSupported = false,
  canMutateBackend = false,
  onOpenAuth,
}) => {
  const [statusOverrides, setStatusOverrides] = useState<
    Record<string, InvestigationDossier['triageStatus']>
  >({});
  const [liveAnalyses, setLiveAnalyses] = useState<Record<string, ThreatAnalysis>>({});
  const [analysisErrors, setAnalysisErrors] = useState<Record<string, string>>({});
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [rerunning, setRerunning] = useState(false);
  const [zoomArtifact, setZoomArtifact] = useState<(typeof FORENSIC_ARTIFACTS)[number] | null>(
    null
  );

  const isBackendConnected = systemStatus.connectionState === 'connected';
  const lastAlertsRef = useRef<AlertEvent[]>(alerts);

  useEffect(() => {
    if (isLoading || alerts === lastAlertsRef.current) {
      return;
    }
    lastAlertsRef.current = alerts;
    if (!isBackendConnected) {
      return;
    }

    setLiveAnalyses((prev) => {
      const { nextCache, cacheChanged } = pruneStaleInvestigationCache(
        prev,
        {},
        alerts,
        isBackendConnected
      );
      return cacheChanged ? nextCache : prev;
    });

    setAnalysisErrors((prev) => {
      const { nextErrors, errorsChanged } = pruneStaleInvestigationCache(
        {},
        prev,
        alerts,
        isBackendConnected
      );
      return errorsChanged ? nextErrors : prev;
    });
  }, [alerts, isLoading, isBackendConnected]);

  const caseOptions = useMemo(() => {
    if (isBackendConnected) {
      return Array.from(new Set(alerts.map((a) => a.event_id)));
    }
    return Array.from(
      new Set([...alerts.map((a) => a.event_id), ...Object.keys(INVESTIGATION_CASES)])
    );
  }, [alerts, isBackendConnected]);

  const effectiveEventId = useMemo(() => {
    if (selectedEventId && caseOptions.includes(selectedEventId)) {
      return selectedEventId;
    }
    return caseOptions[0] ?? '';
  }, [selectedEventId, caseOptions]);

  const cacheKey = `${isBackendConnected ? 'live' : 'demo'}:${effectiveEventId}`;
  const cachedDossier = effectiveEventId ? liveAnalyses[cacheKey] : undefined;
  const cachedError = effectiveEventId ? analysisErrors[cacheKey] : undefined;

  useEffect(() => {
    let active = true;
    if (!effectiveEventId || cachedDossier || cachedError) {
      return () => {
        active = false;
      };
    }

    setAnalyzing(true);
    setAnalysisErrors((prev) => {
      if (!prev[cacheKey]) return prev;
      const next = { ...prev };
      delete next[cacheKey];
      return next;
    });

    onAnalyzeEvent(effectiveEventId)
      .then((res) => {
        if (!active) return;
        setLiveAnalyses((prev) => ({ ...prev, [cacheKey]: res }));
      })
      .catch((err) => {
        if (!active) return;
        const msg =
          err instanceof Error ? err.message : 'Unable to fetch investigation dossier.';
        setAnalysisErrors((prev) => ({ ...prev, [cacheKey]: msg }));
      })
      .finally(() => {
        if (active) setAnalyzing(false);
      });

    return () => {
      active = false;
    };
  }, [effectiveEventId, cacheKey, cachedDossier, cachedError, onAnalyzeEvent]);

  const handleRerunCorrelation = useCallback(async () => {
    if (!effectiveEventId) return;
    setRerunning(true);
    setAnalysisErrors((prev) => {
      if (!prev[cacheKey]) return prev;
      const next = { ...prev };
      delete next[cacheKey];
      return next;
    });

    try {
      const updated = await onAnalyzeEvent(effectiveEventId);
      setLiveAnalyses((prev) => ({ ...prev, [cacheKey]: updated }));
      if (updated.analysisState === 'error') {
        setToastMsg(updated.errorMessage ?? `Analysis failed for ${effectiveEventId}.`);
      } else if (updated.analysisState === 'unavailable') {
        setToastMsg(
          `Backend ML/AI analysis unavailable for ${effectiveEventId} (${updated.investigationStatus}).`
        );
      } else if (updated.dataOrigin === 'backend') {
        setToastMsg(`FastAPI ML/AI analysis completed for ${effectiveEventId}.`);
      } else {
        setToastMsg(
          `Demo sample synthesis refreshed for ${effectiveEventId} (Backend ${systemStatus.connectionState}).`
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to request analysis.';
      setAnalysisErrors((prev) => ({ ...prev, [cacheKey]: msg }));
      setToastMsg(msg);
    } finally {
      setRerunning(false);
      setTimeout(() => setToastMsg(null), 4000);
    }
  }, [effectiveEventId, cacheKey, onAnalyzeEvent, systemStatus.connectionState]);

  const matchingAlert = useMemo(
    () => alerts.find((a) => a.event_id === effectiveEventId),
    [alerts, effectiveEventId]
  );

  // Loading state while alerts are fetched or initial analysis request is in-flight
  if (isLoading || (effectiveEventId && analyzing && !cachedDossier && !cachedError)) {
    return (
      <div className="flex flex-col w-full px-6 py-5 gap-5 max-w-[1720px] mx-auto">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2">
            <span className="inline-block w-2 h-2 rounded-full bg-primary animate-pulse" />
            <span className="font-mono text-[10px] font-semibold text-text-muted tracking-widest uppercase">
              SECURITY OPERATIONS CENTER / THREAT INVESTIGATION
            </span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            AI Threat Investigation & Evidence Analysis
          </h1>
          <p className="font-mono text-[12px] text-secondary">
            Requesting investigation dossier for {effectiveEventId || 'selected alert'}...
          </p>
        </div>

        <div aria-busy="true" aria-label="Loading threat investigation" className="grid grid-cols-1 lg:grid-cols-12 gap-4 animate-pulse">
          <div className="lg:col-span-8 flex flex-col gap-4">
            <div className="h-56 rounded-xl bg-surface-card border border-border-subtle/70" />
            <div className="h-48 rounded-xl bg-surface-card border border-border-subtle/70" />
          </div>
          <div className="lg:col-span-4 flex flex-col gap-4">
            <div className="h-56 rounded-xl bg-surface-card border border-border-subtle/70" />
            <div className="h-48 rounded-xl bg-surface-card border border-border-subtle/70" />
          </div>
        </div>
      </div>
    );
  }

  // Empty state when no alerts exist (e.g. live backend returned 0 alerts)
  if (!effectiveEventId) {
    return (
      <div className="flex flex-col w-full px-6 py-5 gap-5 max-w-[1720px] mx-auto">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2">
            <span className="inline-block w-2 h-2 rounded-full bg-primary" />
            <span className="font-mono text-[10px] font-semibold text-text-muted tracking-widest uppercase">
              SECURITY OPERATIONS CENTER / THREAT INVESTIGATION
            </span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            AI Threat Investigation & Evidence Analysis
          </h1>
        </div>

        <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-10 text-center flex flex-col items-center gap-3">
          <span className="material-symbols-outlined text-[40px] text-text-muted">
            manage_search
          </span>
          <h2 className="text-[18px] font-semibold text-text-primary">
            {isBackendConnected
              ? 'No backend security alerts available to investigate'
              : 'No investigation event selected'}
          </h2>
          <p className="text-[13px] text-text-secondary max-w-lg">
            {apiError
              ? `Backend alert loading failed (${apiError}). Retry backend sync or review Security Alerts.`
              : isBackendConnected
                ? 'FastAPI /api/alerts currently has 0 stored alerts. Ingest a security event or refresh telemetry to inspect an alert here.'
                : 'Select an alert from Security Alerts or refresh telemetry to open an investigation dossier.'}
          </p>
          <div className="flex flex-wrap items-center justify-center gap-2 mt-2">
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
              >
                <span className="material-symbols-outlined text-[15px]">refresh</span>
                <span>Refresh Backend Telemetry</span>
              </button>
            )}
            {onNavigateAlerts && (
              <button
                type="button"
                onClick={onNavigateAlerts}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover font-mono text-[11px] font-semibold transition-colors"
              >
                <span>Open Security Alerts</span>
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  // Fallback dossier object constructed purely from verified alert fields if request rejected unexpectedly
  const baseDossier: InvestigationDossier = cachedDossier ?? {
    eventId: effectiveEventId,
    alertId: matchingAlert?.alert_id ?? null,
    timestamp: matchingAlert?.timestamp ?? 'Unavailable',
    host: matchingAlert?.host ?? 'Unattributed host',
    sourceTool: matchingAlert?.source_tool ?? 'Unavailable',
    eventType: matchingAlert?.event_type ?? 'Security Alert',
    description: matchingAlert?.description ?? 'No description available',
    rawReference: matchingAlert?.raw_reference ?? 'Unavailable',
    vpc: 'Unavailable',
    severity: matchingAlert?.severity ?? 'medium',
    triageStatus: 'UNCONFIRMED TRIAGE',
    triageStage: cachedError ? 'Investigation Error' : 'Pending Analysis',
    investigationStatus: cachedError ? 'ERROR · ANALYSIS FAILED' : 'PENDING ANALYSIS',
    analysisState: cachedError ? 'error' : 'unavailable',
    hasAnomalyScore: Boolean(matchingAlert?.hasAnomalyScore),
    anomalyScore: matchingAlert?.hasAnomalyScore ? matchingAlert.anomalyScore : null,
    mlScoreLabel: matchingAlert?.hasAnomalyScore
      ? 'ML-Derived Anomaly Score (Not a confirmed cyberattack)'
      : 'Unavailable (Not scored by backend ML model)',
    deviationScore: matchingAlert?.hasAnomalyScore ? matchingAlert.anomalyScore : 0,
    deviationSummary: 'No ML anomaly score returned by backend',
    hypothesisTitle: matchingAlert?.event_type ?? 'Security Event',
    confidenceWeight: 'Unavailable',
    correlatedSensors: matchingAlert?.source_tool ?? 'Unavailable',
    isAiGenerated: false,
    dataOrigin: isBackendConnected ? 'backend' : 'sample',
    modelName: matchingAlert?.modelVersion ?? 'Unavailable',
    modelVersion: matchingAlert?.modelVersion ?? null,
    analysisConfidence: null,
    generatedAgo: 'Not generated',
    tokensUsed: null,
    narrativeParagraphs: [],
    recommendedSteps: matchingAlert?.recommendedSteps ?? null,
    playbookActions: [],
    telemetryRows: [
      {
        eventId: effectiveEventId,
        timestamp: matchingAlert?.timestamp ?? 'Unavailable',
        host: matchingAlert?.host ?? 'Unattributed host',
        sourceTool: matchingAlert?.source_tool ?? 'Unavailable',
        severity:
          matchingAlert?.severity === 'critical'
            ? 'CRIT'
            : matchingAlert?.severity === 'high'
              ? 'HIGH'
              : matchingAlert?.severity === 'medium'
                ? 'MED'
                : 'LOW',
        rawRef: matchingAlert?.raw_reference ?? 'Unavailable',
        highlight: true,
      },
    ],
    blastRadiusNodes: null,
    mitrePhases: [],
    errorMessage: cachedError,
  };

  const currentStatus = statusOverrides[baseDossier.eventId] ?? baseDossier.triageStatus;
  const investigationStatusDisplay =
    baseDossier.dataOrigin === 'sample'
      ? currentStatus
      : baseDossier.investigationStatus ?? currentStatus;

  const isAnalysisUnavailable =
    baseDossier.analysisState === 'unavailable' || baseDossier.analysisState === 'pending';
  const isAnalysisError = baseDossier.analysisState === 'error' || Boolean(cachedError);
  const errorText = cachedError ?? baseDossier.errorMessage;

  const triggerDemoAction = (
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

  const eventTimestamp = baseDossier.timestamp ?? matchingAlert?.timestamp ?? 'Unavailable';
  const eventSourceTool =
    baseDossier.sourceTool ?? matchingAlert?.source_tool ?? baseDossier.correlatedSensors;
  const eventType = baseDossier.eventType ?? matchingAlert?.event_type ?? baseDossier.hypothesisTitle;
  const eventDescription =
    baseDossier.description ?? matchingAlert?.description ?? 'No description provided';
  const eventRawRef =
    baseDossier.rawReference ?? matchingAlert?.raw_reference ?? 'Unavailable';
  const hasRealMlScore =
    Boolean(baseDossier.hasAnomalyScore) &&
    baseDossier.anomalyScore !== null &&
    baseDossier.anomalyScore !== undefined;
  const displayedMlScore = hasRealMlScore ? baseDossier.anomalyScore! : null;

  return (
    <div className="flex flex-col w-full px-6 py-5 gap-5 max-w-[1720px] mx-auto">
      {/* Header Block */}
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2">
            <span className="inline-block w-2 h-2 rounded-full bg-primary shadow-[0_0_8px_var(--tg-primary)]" />
            <span className="font-mono text-[10px] font-semibold text-text-muted tracking-widest uppercase">
              SECURITY OPERATIONS CENTER / THREAT DETAIL & INVESTIGATION
            </span>
          </div>
          <h1 className="text-[32px] leading-[40px] tracking-[-0.02em] font-semibold text-text-primary">
            AI Threat Investigation & Evidence Analysis
          </h1>
          <p className="text-[14px] leading-[20px] text-text-secondary">
            Separated threat severity, ML-derived anomaly scoring, evidence attribution, and AI-assisted explanation.
          </p>
        </div>

        {/* Telemetry Model Indicators + Active Dossier Selector */}
        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative">
            <select
              aria-label="Select event dossier"
              value={effectiveEventId}
              onChange={(e) => onSelectEventId(e.target.value)}
              className="appearance-none pl-3 pr-8 py-1.5 rounded-full bg-surface-card border border-border-subtle font-mono text-[11px] text-primary font-semibold focus:outline-none cursor-pointer"
            >
              {caseOptions.map((id) => (
                <option key={id} value={id}>
                  Event: {id}
                </option>
              ))}
            </select>
            <span className="material-symbols-outlined pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-primary text-[15px]">
              expand_more
            </span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-surface-card text-text-secondary border border-border-subtle/50">
            <span className="material-symbols-outlined text-[14px] text-primary">psychology</span>
            <span className="font-mono text-[11px]">
              MODEL:{' '}
              <span className="text-text-primary">
                {baseDossier.modelVersion ?? 'Unavailable'}
              </span>
            </span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-surface-card text-text-secondary border border-border-subtle/50">
            <span className="material-symbols-outlined text-[14px] text-secondary">insights</span>
            <span className="font-mono text-[11px]">
              {!baseDossier.isAiGenerated &&
              baseDossier.analysisConfidence === null &&
              baseDossier.dataOrigin === 'backend' &&
              baseDossier.analysisState === 'completed' ? (
                <>
                  SYNTHESIS:{' '}
                  <span className="text-secondary font-semibold">LOCAL HYBRID</span>
                </>
              ) : (
                <>
                  AI CONFIDENCE:{' '}
                  <span className="text-secondary font-semibold tabular-nums">
                    {baseDossier.analysisConfidence !== null
                      ? `${baseDossier.analysisConfidence}%`
                      : 'Unavailable'}
                  </span>
                </>
              )}
            </span>
          </div>

          <div
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-full ${
              baseDossier.dataOrigin === 'backend' &&
              isBackendConnected &&
              baseDossier.analysisState === 'completed'
                ? 'bg-status-operational/10 text-status-operational'
                : 'bg-severity-medium/10 text-severity-medium'
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                baseDossier.dataOrigin === 'backend' &&
                isBackendConnected &&
                baseDossier.analysisState === 'completed'
                  ? 'bg-status-operational animate-pulse'
                  : 'bg-severity-medium'
              }`}
            />
            <span className="font-mono text-[11px] uppercase">
              {baseDossier.dataOrigin === 'backend' && isBackendConnected
                ? baseDossier.analysisState === 'completed'
                  ? baseDossier.isAiGenerated
                    ? 'POST /api/events/{id}/analyze: GEMINI LIVE'
                    : baseDossier.providerStatus === 'fallback_unconfigured' ||
                        baseDossier.providerStatus === 'unconfigured' ||
                        Boolean(
                          baseDossier.modelVersion &&
                            !/severity-priority/i.test(baseDossier.modelVersion)
                        )
                      ? 'Event Analysis: HYBRID ML & RULES'
                      : 'Event Analysis: RULE-BASED LIVE'
                  : 'Backend Connected · Investigation Unavailable'
                : 'Backend Disconnected · Demo Data'}
            </span>
          </div>
        </div>
      </div>

      {/* Provenance / Error / Availability Banner */}
      <div
        role={isAnalysisError ? 'alert' : undefined}
        className={`relative overflow-hidden rounded-xl bg-surface-card p-3.5 shadow-md border flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
          isAnalysisError
            ? 'border-severity-critical/40 bg-severity-critical/5'
            : isAnalysisUnavailable
              ? 'border-severity-high/35 bg-severity-high/5'
              : 'border-severity-medium/25'
        }`}
      >
        <div className="flex items-start gap-3">
          <span
            className={`material-symbols-outlined text-[20px] shrink-0 mt-0.5 ${
              isAnalysisError
                ? 'text-severity-critical'
                : isAnalysisUnavailable
                  ? 'text-severity-high'
                  : 'text-severity-medium'
            }`}
          >
            {isAnalysisError ? 'error_outline' : 'warning'}
          </span>
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className={`font-mono text-[11px] font-semibold tracking-wider uppercase ${
                  isAnalysisError
                    ? 'text-severity-critical'
                    : isAnalysisUnavailable
                      ? 'text-severity-high'
                      : 'text-severity-medium'
                }`}
              >
                {isAnalysisError
                  ? 'BACKEND INVESTIGATION ERROR'
                  : isAnalysisUnavailable
                    ? baseDossier.errorCode === 'event_not_found'
                      ? 'EVENT NOT FOUND IN BACKEND SECURITY_EVENTS'
                      : 'BACKEND ML / AI INVESTIGATION UNAVAILABLE'
                    : baseDossier.dataOrigin === 'sample'
                      ? 'DEMO SAMPLE INVESTIGATION · NOT LIVE SECURITY TELEMETRY'
                      : baseDossier.isAiGenerated
                        ? 'GEMINI AI-GENERATED HYPOTHESIS · REQUIRES HUMAN VERIFICATION'
                        : 'HYBRID ML & RULE SYNTHESIS · VERIFY AGAINST EVIDENCE'}
              </span>
              <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-text-secondary font-bold">
                {baseDossier.dataOrigin === 'backend' &&
                baseDossier.analysisState === 'completed' &&
                !baseDossier.isAiGenerated
                  ? 'DETERMINISTIC SYNTHESIS'
                  : 'NON-DETERMINISTIC'}
              </span>
              {(analyzing || rerunning) && (
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-primary/15 text-primary font-semibold animate-pulse">
                  REQUESTING ANALYSIS...
                </span>
              )}
            </div>
            <p className="text-[12px] text-text-secondary leading-relaxed">
              {isAnalysisError
                ? `Failed to retrieve backend investigation (${errorText ?? 'Unknown API error'}). Real event metadata is preserved below without fabricating scores or narratives.`
                : isAnalysisUnavailable
                  ? baseDossier.errorCode === 'event_not_found'
                    ? `FastAPI backend connected, but ${effectiveEventId} was not found in backend security_events (${errorText ?? 'HTTP 404 event_not_found'}). Refresh alerts or ingest the event first.`
                    : `FastAPI backend is connected, but investigation returned unavailable (${errorText ?? baseDossier.investigationStatus}). Verify missing backend AI credentials or /api/events/{event_id}/analyze deployment.`
                  : baseDossier.dataOrigin === 'sample'
                    ? 'Backend is disconnected. Displaying labelled demonstration telemetry and sample ML/AI synthesis — not real security detections.'
                    : baseDossier.isAiGenerated
                      ? 'Anomaly scores represent statistical deviation only (never a confirmed cyberattack). Verify AI explanations against raw event evidence before acting.'
                      : baseDossier.modelVersion &&
                          !/severity-priority/i.test(baseDossier.modelVersion)
                        ? 'Backend combined IsolationForest/statistical anomaly scoring and detection rules with deterministic evidence synthesis (Gemini API key unconfigured on server). Verify against raw event evidence before acting.'
                        : 'Backend returned deterministic rule-based severity priority scoring (external LLM/ML inference not yet configured). Verify against raw event evidence before acting.'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {(isAnalysisError || isAnalysisUnavailable || baseDossier.dataOrigin === 'backend') && (
            <button
              type="button"
              onClick={() => void handleRerunCorrelation()}
              disabled={rerunning}
              className="flex items-center gap-1 px-2.5 py-1.5 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors disabled:opacity-60"
            >
              <span className={`material-symbols-outlined text-[14px] ${rerunning ? 'animate-spin' : ''}`}>
                refresh
              </span>
              <span>{rerunning ? 'Retrying...' : 'Retry Analysis'}</span>
            </button>
          )}
          {onRetry && (apiError || !isBackendConnected) && (
            <button
              type="button"
              onClick={onRetry}
              className="flex items-center gap-1 px-2.5 py-1.5 rounded bg-surface-container text-text-primary font-mono text-[11px] font-semibold hover:bg-surface-hover transition-colors"
            >
              <span className="material-symbols-outlined text-[14px]">sync</span>
              <span>Sync API</span>
            </button>
          )}
        </div>
      </div>

      {/* Main Workspace Split Canvas (8 cols / 4 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* LEFT / CENTER COLUMN (8 cols) */}
        <div className="lg:col-span-8 flex flex-col gap-5">
          {/* Card 1: Event Metadata, Evidence Reference & Strictly Separated ML/Severity Metrics */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-4">
            <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-border-subtle/50">
              <div className="flex items-start gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-surface-container flex items-center justify-center text-primary shrink-0 mt-0.5">
                  <span className="material-symbols-outlined text-[18px]">fingerprint</span>
                </div>
                <div className="flex flex-col gap-0.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-[14px] text-text-primary font-bold">
                      {baseDossier.eventId}
                    </span>
                    {baseDossier.alertId && (
                      <span className="px-2 py-0.5 rounded bg-surface-container font-mono text-[10px] text-text-secondary">
                        Alert ID: {baseDossier.alertId}
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-[11px] text-text-muted">
                    Timestamp: <span className="text-text-secondary">{eventTimestamp}</span>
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
                  THREAT SEVERITY: {baseDossier.severity}
                </span>
                <span
                  className={`px-2.5 py-1 rounded-full font-mono text-[11px] font-semibold tracking-wide uppercase ${
                    isAnalysisError
                      ? 'bg-severity-critical/15 text-severity-critical'
                      : isAnalysisUnavailable
                        ? 'bg-surface-container text-text-secondary'
                        : currentStatus === 'CONFIRMED THREAT'
                          ? 'bg-severity-critical/15 text-severity-critical'
                          : currentStatus === 'FALSE POSITIVE'
                            ? 'bg-severity-low/15 text-severity-low'
                            : 'bg-severity-high/15 text-severity-high'
                  }`}
                >
                  STATUS: {investigationStatusDisplay}
                </span>
              </div>
            </div>

            {/* Separate Event Fields Grid (Task 1) */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-1">
                <span className="font-mono text-[10px] text-text-muted uppercase">Host</span>
                <span className="font-mono text-[12px] text-text-primary font-medium break-all">
                  {baseDossier.host}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-1">
                <span className="font-mono text-[10px] text-text-muted uppercase">
                  Source Tool
                </span>
                <span className="font-mono text-[12px] text-secondary font-medium">
                  {eventSourceTool}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-1">
                <span className="font-mono text-[10px] text-text-muted uppercase">
                  Evidence / Raw Reference
                </span>
                <span className="font-mono text-[12px] text-text-primary break-all">
                  {eventRawRef}
                </span>
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-surface-container-low flex flex-col gap-1">
              <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                Event Type & Description
              </span>
              <span className="text-[14px] font-semibold text-text-primary">{eventType}</span>
              <p className="text-[13px] text-text-secondary leading-relaxed">{eventDescription}</p>
            </div>

            {/* Task 2: Strict Separation of Threat Severity, ML Anomaly Score, Model Version & Investigation Status */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 p-3.5 rounded-lg bg-surface-container-low border border-border-subtle/50">
              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                    {baseDossier.mlScoreLabel ??
                      'ML-Derived Anomaly Score (Not a Confirmed Attack)'}
                  </span>
                  <span
                    className={`font-mono text-[12px] font-bold tabular-nums whitespace-nowrap shrink-0 ${
                      hasRealMlScore ? 'text-severity-high' : 'text-text-muted'
                    }`}
                  >
                    {displayedMlScore !== null ? `${displayedMlScore} / 100` : 'Unavailable'}
                  </span>
                </div>
                {displayedMlScore !== null ? (
                  <div className="w-full bg-surface-container-highest rounded-full h-1.5 overflow-hidden">
                    <div
                      className="bg-severity-high h-full rounded-full transition-all duration-300"
                      style={{ width: `${displayedMlScore}%` }}
                    />
                  </div>
                ) : (
                  <div className="w-full border border-dashed border-border-subtle rounded px-2 py-1 font-mono text-[10px] text-text-muted">
                    No backend ML score computed — frontend will not fabricate a score.
                  </div>
                )}
                <div className="flex items-center gap-1.5 mt-0.5">
                  <span
                    className={`inline-block w-1.5 h-1.5 rounded-full shrink-0 ${
                      hasRealMlScore ? 'bg-severity-high' : 'bg-text-muted'
                    }`}
                  />
                  <span className="font-mono text-[11px] text-text-secondary">
                    {baseDossier.deviationSummary}
                  </span>
                </div>
              </div>

              <div className="flex flex-col gap-1.5 md:pl-3 md:border-l md:border-border-subtle/40">
                <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                  Model Version & Investigation Status
                </span>
                <div className="flex items-center justify-between gap-2 text-[12px]">
                  <span className="font-mono text-text-muted">Model Version:</span>
                  <span className="font-mono text-text-primary font-medium">
                    {baseDossier.modelVersion ?? 'Unavailable'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 text-[12px]">
                  <span className="font-mono text-text-muted">Investigation Status:</span>
                  <span className="font-mono text-primary font-semibold uppercase">
                    {investigationStatusDisplay}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 text-[12px]">
                  <span className="font-mono text-text-muted">Threat Severity:</span>
                  <span className="font-mono text-text-primary font-semibold uppercase">
                    {baseDossier.severity}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Card 2: AI-Generated Investigation Explanation & Recommended Next Steps */}
          <div className="relative rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-md overflow-hidden">
            <div className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-primary via-secondary to-primary" />
            <div className="flex flex-col gap-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <div className="w-7 h-7 rounded-lg bg-primary/10 flex items-center justify-center text-primary">
                    <span className="material-symbols-outlined text-[16px]">auto_awesome</span>
                  </div>
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-mono text-[10px] text-primary font-bold tracking-widest uppercase">
                      {baseDossier.dataOrigin === 'backend' &&
                      !baseDossier.isAiGenerated &&
                      baseDossier.narrativeParagraphs.length > 0
                        ? 'HYBRID EVIDENCE SYNTHESIS'
                        : 'AI-GENERATED EXPLANATION'}
                    </span>
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-primary/10 text-primary uppercase">
                      {baseDossier.narrativeParagraphs.length > 0
                        ? baseDossier.dataOrigin === 'backend' && !baseDossier.isAiGenerated
                          ? 'Local Evidence Synthesis · No External LLM'
                          : 'Gemini AI · Verify Evidence'
                        : 'Unavailable'}
                    </span>
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-surface-container text-severity-medium uppercase">
                      {baseDossier.dataOrigin === 'backend' ? 'Live API' : 'Demo Sample · Not Live'}
                    </span>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-[11px] text-text-muted">
                    {baseDossier.tokensUsed !== null
                      ? `${baseDossier.generatedAgo} · ${baseDossier.tokensUsed} tokens`
                      : baseDossier.generatedAgo}
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleRerunCorrelation()}
                    disabled={rerunning}
                    className="flex items-center gap-1 px-2.5 py-1 rounded bg-surface-container-low hover:bg-surface-hover font-mono text-[11px] text-secondary transition-colors disabled:opacity-60"
                  >
                    <span
                      className={`material-symbols-outlined text-[14px] ${
                        rerunning ? 'animate-spin' : ''
                      }`}
                    >
                      refresh
                    </span>
                    <span>{rerunning ? 'Requesting...' : 'Re-correlate'}</span>
                  </button>
                </div>
              </div>

              {baseDossier.narrativeParagraphs.length > 0 ? (
                <div className="flex flex-col gap-2 text-text-secondary text-[14px] leading-relaxed bg-surface-container-lowest/50 p-3.5 rounded-lg border border-border-subtle/40">
                  {baseDossier.narrativeParagraphs.map((para, idx) => (
                    <p key={idx}>{para}</p>
                  ))}
                </div>
              ) : (
                <div className="p-4 rounded-lg bg-surface-container-lowest/60 border border-dashed border-border-subtle flex flex-col gap-2">
                  <div className="flex items-center gap-2 font-mono text-[11px] font-semibold text-severity-high uppercase">
                    <span className="material-symbols-outlined text-[16px]">cloud_off</span>
                    <span>
                      {isAnalysisError
                        ? 'AI Investigation Request Failed'
                        : 'AI Investigation Explanation Unavailable'}
                    </span>
                  </div>
                  <p className="text-[13px] text-text-secondary leading-relaxed">
                    {errorText
                      ? `Backend response: ${errorText.replace(/\.+$/, '')}. No AI narrative was returned by the server.`
                      : 'The backend has not generated an AI explanation for this event yet (missing AI credentials or analysis endpoint pending).'}
                  </p>
                  <div>
                    <button
                      type="button"
                      onClick={() => void handleRerunCorrelation()}
                      disabled={rerunning}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors"
                    >
                      <span className="material-symbols-outlined text-[14px]">refresh</span>
                      <span>Retry AI Investigation</span>
                    </button>
                  </div>
                </div>
              )}

              {/* Recommended Next Steps (rendered only when provided) */}
              <div className="flex flex-col gap-1.5">
                <span className="font-mono text-[10px] font-semibold text-text-muted uppercase">
                  Recommended Next Steps
                </span>
                {baseDossier.playbookActions.length > 0 ? (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1">
                    {baseDossier.playbookActions.map((act) =>
                      baseDossier.dataOrigin === 'sample' ? (
                        <button
                          key={act.title}
                          type="button"
                          onClick={() =>
                            triggerDemoAction('approve', `Demo staged: ${act.title}`)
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
                            <span className="font-mono text-[11px] text-text-muted">
                              {act.detail}
                            </span>
                          </div>
                        </button>
                      ) : (
                        <div
                          key={act.title}
                          className="flex items-start gap-2.5 p-2.5 rounded-lg bg-surface-container-low border border-border-subtle/40 text-left"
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
                            <span className="font-mono text-[11px] text-text-muted">
                              {act.detail}
                            </span>
                          </div>
                        </div>
                      )
                    )}
                  </div>
                ) : baseDossier.recommendedSteps && baseDossier.recommendedSteps.length > 0 ? (
                  <ul className="list-disc pl-5 text-[13px] text-text-secondary space-y-1 bg-surface-container-low p-3 rounded-lg">
                    {baseDossier.recommendedSteps.map((step, idx) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ul>
                ) : (
                  <div className="p-3 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
                    No recommended next steps returned by the backend for this event.
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Card 3: Supporting Forensic Evidence Table */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-text-secondary text-[18px]">
                  table_rows
                </span>
                <h2 className="text-[16px] font-semibold text-text-primary">
                  Normalized Event Evidence
                </h2>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-text-muted text-[14px]">lock</span>
                <span className="font-mono text-[11px] text-text-muted">
                  Raw reference attribution
                </span>
              </div>
            </div>

            <div className="overflow-x-auto rounded-lg bg-surface-container-low">
              <table className="w-full text-left text-[12px]">
                <thead>
                  <tr className="bg-surface-container text-text-muted font-mono text-[10px] font-semibold uppercase tracking-wider">
                    <th className="px-2.5 py-2">Event ID</th>
                    <th className="px-2.5 py-2">Timestamp</th>
                    <th className="px-2.5 py-2">Host</th>
                    <th className="px-2.5 py-2">Source Tool</th>
                    <th className="px-2.5 py-2">Severity</th>
                    <th className="px-2.5 py-2">Evidence / Raw Ref</th>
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
                      <td className="px-2.5 py-2 font-mono text-[11px] text-text-primary break-all">
                        {row.eventId}
                      </td>
                      <td className="px-2.5 py-2 font-mono text-[11px] text-text-secondary tabular-nums">
                        {row.timestamp}
                      </td>
                      <td className="px-2.5 py-2 font-mono text-[11px] text-text-secondary break-all">
                        {row.host}
                      </td>
                      <td className="px-2.5 py-2 font-mono text-[11px] text-secondary">
                        {row.sourceTool}
                      </td>
                      <td className="px-2.5 py-2">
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
                        className={`px-2.5 py-2 font-mono text-[11px] break-all ${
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

        {/* RIGHT COLUMN: Correlation Graph, MITRE Alignment & Gated Actions (4 cols) */}
        <div className="lg:col-span-4 flex flex-col gap-5">
          {/* Blast Radius / Event Context */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-secondary text-[18px]">hub</span>
                <h2 className="text-[16px] font-semibold text-text-primary">
                  Entity Correlation Context
                </h2>
              </div>
              <span className="px-2.5 py-1 rounded-full bg-surface-container font-mono text-[11px] text-text-secondary">
                {baseDossier.blastRadiusNodes ? '3 Nodes Correlated' : 'Telemetry Summary'}
              </span>
            </div>

            {baseDossier.blastRadiusNodes ? (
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
                      Target Host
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
            ) : (
              <div className="p-3 rounded-lg bg-surface-container-low flex flex-col gap-2 font-mono text-[11px]">
                <div className="flex justify-between gap-2">
                  <span className="text-text-muted">Source Tool:</span>
                  <span className="text-secondary">{eventSourceTool}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-text-muted">Host:</span>
                  <span className="text-text-primary break-all">{baseDossier.host}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-text-muted">Raw Ref:</span>
                  <span className="text-text-secondary break-all">{eventRawRef}</span>
                </div>
                <p className="text-[11px] text-text-muted pt-1 border-t border-border-subtle/40 font-sans">
                  Lateral entity graph unavailable — backend did not return correlated graph nodes for this event.
                </p>
              </div>
            )}
          </div>

          {/* MITRE ATT&CK Alignment Card */}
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

            {baseDossier.mitrePhases.length > 0 ? (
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
            ) : (
              <div className="p-3 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
                No MITRE ATT&CK techniques mapped by backend for this event.
              </div>
            )}
          </div>

          {/* Analyst Action Center & Decision Controls (Strictly Gated by Backend Support & Authorization) */}
          <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-primary text-[18px]">
                  verified_user
                </span>
                <h2 className="text-[16px] font-semibold text-text-primary">Analyst Actions</h2>
              </div>
              <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-text-muted uppercase">
                {baseDossier.dataOrigin === 'backend'
                  ? canMutateBackend
                    ? 'Live Authenticated'
                    : authSupported
                      ? 'Sign In Required'
                      : 'Read-Only API'
                  : 'Demo Local'}
              </span>
            </div>

            {baseDossier.dataOrigin === 'backend' && !canMutateBackend ? (
              <div className="p-3.5 rounded-lg bg-surface-container-low border border-border-subtle/60 flex flex-col gap-2">
                <div className="flex items-center gap-2 text-severity-medium font-mono text-[11px] font-semibold uppercase">
                  <span className="material-symbols-outlined text-[16px]">
                    {authSupported ? 'lock' : 'link_off'}
                  </span>
                  <span>
                    {authSupported ? 'Analyst Sign-In Required' : 'Read-Only Backend Investigation'}
                  </span>
                </div>
                <p className="text-[12px] text-text-secondary leading-relaxed">
                  {authSupported
                    ? 'Sign in as an Analyst or Admin to triage this event via PATCH /api/alerts or stage dry-run SOAR capture/escalation actions.'
                    : 'Connected FastAPI backend supports /api/events/{id}/analyze but does not expose /api/auth, PATCH /api/alerts, or SOAR write endpoints.'}
                </p>
                {authSupported && onOpenAuth && (
                  <button
                    type="button"
                    onClick={onOpenAuth}
                    className="mt-1 px-3 py-1.5 rounded bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary transition-colors self-start"
                  >
                    Sign In to Triage
                  </button>
                )}
              </div>
            ) : (
              <div className="flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() =>
                    triggerDemoAction(
                      'approve',
                      baseDossier.dataOrigin === 'backend'
                        ? 'Alert marked triaged in FastAPI.'
                        : 'Demo action recorded: hypothesis confirmed locally.',
                      'CONFIRMED THREAT'
                    )
                  }
                  className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-primary hover:bg-secondary text-surface-container-lowest text-[13px] font-semibold transition-all"
                >
                  <span className="material-symbols-outlined text-[18px]">check_circle</span>
                  <span>
                    {baseDossier.dataOrigin === 'backend'
                      ? 'Confirm Threat & Triage'
                      : 'Approve Hypothesis (Demo)'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    triggerDemoAction(
                      'pcap',
                      baseDossier.dataOrigin === 'backend'
                        ? `Dry-run PCAP request queued in SOAR for ${baseDossier.host}.`
                        : `Demo PCAP sensor request staged for ${baseDossier.host}.`
                    )
                  }
                  className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-text-primary text-[13px] transition-colors"
                >
                  <span className="material-symbols-outlined text-secondary text-[18px]">
                    download_for_offline
                  </span>
                  <span>
                    {baseDossier.dataOrigin === 'backend'
                      ? 'Stage Packet Capture (Dry-Run)'
                      : 'Stage Packet Capture (Demo)'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    triggerDemoAction(
                      'escalate',
                      baseDossier.dataOrigin === 'backend'
                        ? `Escalated ${baseDossier.eventId} via live incident queue.`
                        : 'Demo escalation recorded to Tier 2 Lead.',
                      'ESCALATED TIER 2'
                    )
                  }
                  className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-text-primary text-[13px] transition-colors"
                >
                  <span className="material-symbols-outlined text-severity-medium text-[18px]">
                    arrow_upward
                  </span>
                  <span>
                    {baseDossier.dataOrigin === 'backend'
                      ? 'Escalate to Tier 2 Incident'
                      : 'Escalate to Tier 2 (Demo)'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    triggerDemoAction(
                      'false_positive',
                      baseDossier.dataOrigin === 'backend'
                        ? `Suppressed ${baseDossier.eventId} as false positive in FastAPI.`
                        : 'Demo flag recorded: marked as false positive.',
                      'FALSE POSITIVE'
                    )
                  }
                  className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover text-text-muted hover:text-severity-critical text-[13px] transition-colors"
                >
                  <span className="material-symbols-outlined text-[18px]">cancel</span>
                  <span>
                    {baseDossier.dataOrigin === 'backend'
                      ? 'Flag False Positive'
                      : 'Flag False Positive (Demo)'}
                  </span>
                </button>
              </div>
            )}

            {toastMsg && (
              <div className="flex items-center gap-2 p-2.5 rounded-lg bg-status-operational/10 text-status-operational">
                <span className="material-symbols-outlined text-[16px] shrink-0">task_alt</span>
                <span className="font-mono text-[11px]">{toastMsg}</span>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Forensic Snapshot Gallery Section (Demo Mode Only — never fabricate artifacts on live backend events) */}
      {baseDossier.dataOrigin === 'sample' && (
        <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 shadow-sm flex flex-col gap-3 mt-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="material-symbols-outlined text-primary text-[18px]">photo_camera</span>
              <h2 className="text-[16px] font-semibold text-text-primary">
                Demo Forensic Artifact Previews
              </h2>
            </div>
            <span className="font-mono text-[11px] text-severity-medium uppercase">
              Sample Artifacts · Demo Mode Only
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
      )}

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
