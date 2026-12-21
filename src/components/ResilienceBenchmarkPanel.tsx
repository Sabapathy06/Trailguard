import React, { useCallback, useEffect, useState } from 'react';
import {
  AttackScenario,
  BenchmarkReport,
  SoarTierSummary,
  SystemStatus,
} from '../types/soc';
import {
  fetchLatestBenchmarkApi,
  fetchScenariosApi,
  fetchSoarTiersApi,
  runBenchmarkApi,
  runScenarioApi,
} from '../services/trailguardApi';

interface ResilienceBenchmarkPanelProps {
  systemStatus: SystemStatus;
  canMutate: boolean;
  onToast?: (msg: string, tone?: 'success' | 'info' | 'warning' | 'error') => void;
}

export const ResilienceBenchmarkPanel: React.FC<ResilienceBenchmarkPanelProps> = ({
  systemStatus,
  canMutate,
  onToast,
}) => {
  const isConnected = systemStatus.connectionState === 'connected';
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [scenarios, setScenarios] = useState<AttackScenario[]>([]);
  const [tiers, setTiers] = useState<SoarTierSummary | null>(null);
  const [mlBench, setMlBench] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(false);
  const [runningBench, setRunningBench] = useState(false);
  const [runningScenario, setRunningScenario] = useState<string | null>(null);
  const [unavailableNote, setUnavailableNote] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    if (!isConnected) return;
    setLoading(true);
    setUnavailableNote(null);
    const [bRes, sRes, tRes] = await Promise.all([
      fetchLatestBenchmarkApi(),
      fetchScenariosApi(),
      fetchSoarTiersApi(),
    ]);
    if (bRes.statusCode === 404 && sRes.statusCode === 404) {
      setUnavailableNote(
        'Deploy the updated backend endpoints (/api/benchmarks, /api/scenarios, /api/soar/tiers) to run live evaluations.'
      );
    } else {
      setBenchmark(bRes.data?.benchmark ?? null);
      const mlRaw = bRes.data?.ml_status as { benchmark_metrics?: Record<string, unknown> } | undefined;
      setMlBench(mlRaw?.benchmark_metrics ?? null);
      setScenarios(sRes.data ?? []);
      setTiers(tRes.data ?? null);
    }
    setLoading(false);
  }, [isConnected]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleRunBenchmark = async () => {
    setRunningBench(true);
    const res = await runBenchmarkApi();
    setRunningBench(false);
    if (res.data) {
      setBenchmark(res.data);
      onToast?.(`Benchmark ${res.data.run_id} completed.`, 'success');
    } else {
      onToast?.(res.error ?? 'Sign in as Analyst or Admin to run benchmarks.', 'warning');
    }
  };

  const handleRunScenario = async (scenarioId: string) => {
    setRunningScenario(scenarioId);
    const res = await runScenarioApi(scenarioId);
    setRunningScenario(null);
    if (res.data) {
      onToast?.(
        `Replayed ${scenarioId}: ${res.data.events_ingested} events, ${res.data.alerts_created} alerts.`,
        'success'
      );
      void loadAll();
    } else {
      onToast?.(res.error ?? 'Sign in as Analyst or Admin to replay scenarios.', 'warning');
    }
  };

  const pct = (v: number) => `${(v * 100).toFixed(1)}%`;

  return (
    <div className="flex flex-col gap-5">
      {/* Header + Actions */}
      <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-[18px] font-semibold text-text-primary">
              Benchmark comparison, scenarios &amp; dataset training
            </h2>
            <p className="text-[13px] text-text-secondary">
              Compares <strong className="text-text-primary">measured</strong> pipeline accuracy
              (Rule-Only baseline vs TrailGuard hybrid), <strong className="text-text-primary">estimated</strong>{' '}
              manual-triage effort assumptions, and <strong className="text-text-primary">simulated</strong>{' '}
              attack scenario replays.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            <button
              type="button"
              disabled={!isConnected || loading}
              onClick={() => void loadAll()}
              className="px-3 py-1.5 rounded-lg bg-surface-container border border-border-subtle font-mono text-[11px] font-semibold text-text-primary hover:bg-surface-hover disabled:opacity-50"
            >
              {loading ? 'Refreshing...' : 'Refresh'}
            </button>
            <button
              type="button"
              disabled={!isConnected || !canMutate || runningBench || Boolean(unavailableNote)}
              onClick={() => void handleRunBenchmark()}
              title={!canMutate ? 'Sign in as Analyst or Admin to execute benchmark' : undefined}
              className="px-3 py-1.5 rounded-lg bg-primary text-on-primary font-mono text-[11px] font-semibold hover:bg-secondary disabled:opacity-50"
            >
              {runningBench ? 'Running Benchmark...' : 'Run Benchmark'}
            </button>
          </div>
        </div>

        {unavailableNote && (
          <div className="p-3 rounded-lg bg-severity-medium/10 border border-severity-medium/30 font-mono text-[11px] text-severity-medium">
            {unavailableNote}
          </div>
        )}

        {/* Comparison Chart & Table */}
        {benchmark ? (
          <div className="flex flex-col gap-4">
            <div className="flex items-center justify-between flex-wrap gap-2 text-[12px] text-text-muted">
              <span>
                <strong className="text-text-primary">Measured run:</strong>{' '}
                <span className="font-mono text-text-primary">{benchmark.run_id}</span> ·{' '}
                {benchmark.total_events} events ({benchmark.malicious_events} malicious,{' '}
                {benchmark.benign_noise_events} benign noise)
              </span>
              <span className="tabular-nums">{benchmark.created_at}</span>
            </div>

            {/* SVG Bar Comparison Chart (Rule-Only vs TrailGuard Hybrid) */}
            {(() => {
              const rows = [
                {
                  label: 'Precision',
                  hint: 'Share of alerts that are real threats (higher is better)',
                  baseline: Math.max(0, Math.min(100, benchmark.rule_only_baseline.precision * 100)),
                  hybrid: Math.max(0, Math.min(100, benchmark.trailguard_hybrid.precision * 100)),
                },
                {
                  label: 'Recall',
                  hint: 'Share of real threats caught (higher is better)',
                  baseline: Math.max(0, Math.min(100, benchmark.rule_only_baseline.recall * 100)),
                  hybrid: Math.max(0, Math.min(100, benchmark.trailguard_hybrid.recall * 100)),
                },
                {
                  label: 'F1 Score',
                  hint: 'Balance of precision and recall (higher is better)',
                  baseline: Math.max(0, Math.min(100, benchmark.rule_only_baseline.f1_score * 100)),
                  hybrid: Math.max(0, Math.min(100, benchmark.trailguard_hybrid.f1_score * 100)),
                },
                {
                  label: 'False Positive Rate',
                  hint: 'Share of benign events wrongly flagged (lower is better)',
                  baseline: Math.max(0, Math.min(100, benchmark.rule_only_baseline.false_positive_rate * 100)),
                  hybrid: Math.max(0, Math.min(100, benchmark.trailguard_hybrid.false_positive_rate * 100)),
                },
              ];
              const chartW = 640;
              const chartH = 220;
              const padL = 44;
              const padR = 20;
              const padT = 22;
              const padB = 40;
              const plotW = chartW - padL - padR;
              const plotH = chartH - padT - padB;
              const groupW = plotW / rows.length;
              const barW = Math.min(34, groupW * 0.28);

              return (
                <div className="rounded-lg bg-surface-container-low border border-border-subtle/50 p-4 flex flex-col gap-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-text-primary">
                      Measured detection comparison (%)
                    </span>
                    <div className="flex items-center gap-4 text-[12px] text-text-secondary">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-3 h-3 rounded-sm bg-text-muted/60 inline-block" />
                        Rule-only baseline
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-3 h-3 rounded-sm bg-primary inline-block" />
                        TrailGuard hybrid
                      </span>
                    </div>
                  </div>
                  <div className="w-full overflow-x-auto">
                    <svg
                      viewBox={`0 0 ${chartW} ${chartH}`}
                      className="w-full min-w-[420px] max-w-[780px] h-auto"
                      role="img"
                      aria-label="Bar chart comparing Rule-Only Baseline and TrailGuard Hybrid across Precision, Recall, F1 Score, and False Positive Rate in percent"
                    >
                      {[0, 25, 50, 75, 100].map((tick) => {
                        const y = padT + plotH - (tick / 100) * plotH;
                        return (
                          <g key={tick}>
                            <line
                              x1={padL}
                              y1={y}
                              x2={chartW - padR}
                              y2={y}
                              stroke="var(--tg-border-subtle)"
                              strokeDasharray={tick === 0 ? undefined : '3 3'}
                              strokeWidth="1"
                            />
                            <text
                              x={padL - 8}
                              y={y + 4}
                              textAnchor="end"
                              fill="var(--tg-text-muted)"
                              fontSize="11"
                            >
                              {tick}%
                            </text>
                          </g>
                        );
                      })}
                      {rows.map((r, i) => {
                        const cx = padL + i * groupW + groupW / 2;
                        const hBase = (r.baseline / 100) * plotH;
                        const hHyb = (r.hybrid / 100) * plotH;
                        const xBase = cx - barW - 4;
                        const xHyb = cx + 4;
                        const yBase = padT + plotH - hBase;
                        const yHyb = padT + plotH - hHyb;
                        return (
                          <g key={r.label}>
                            <rect
                              x={xBase}
                              y={yBase}
                              width={barW}
                              height={Math.max(2, hBase)}
                              rx="3"
                              fill="var(--tg-text-muted)"
                              fillOpacity="0.6"
                            >
                              <title>{`${r.label} — Rule-only: ${r.baseline.toFixed(1)}% (${r.hint})`}</title>
                            </rect>
                            <text
                              x={xBase + barW / 2}
                              y={Math.max(12, yBase - 5)}
                              textAnchor="middle"
                              fill="var(--tg-text-secondary)"
                              fontSize="10"
                            >
                              {r.baseline.toFixed(0)}%
                            </text>
                            <rect
                              x={xHyb}
                              y={yHyb}
                              width={barW}
                              height={Math.max(2, hHyb)}
                              rx="3"
                              fill="var(--tg-primary)"
                            >
                              <title>{`${r.label} — TrailGuard hybrid: ${r.hybrid.toFixed(1)}% (${r.hint})`}</title>
                            </rect>
                            <text
                              x={xHyb + barW / 2}
                              y={Math.max(12, yHyb - 5)}
                              textAnchor="middle"
                              fill="var(--tg-primary)"
                              fontSize="10"
                              fontWeight="600"
                            >
                              {r.hybrid.toFixed(0)}%
                            </text>
                            <text
                              x={cx}
                              y={chartH - 16}
                              textAnchor="middle"
                              fill="var(--tg-text-primary)"
                              fontSize="11"
                              fontWeight="500"
                            >
                              {r.label}
                            </text>
                          </g>
                        );
                      })}
                    </svg>
                  </div>
                  <p className="text-[11px] text-text-muted">
                    Higher is better for Precision, Recall, and F1 Score. Lower is better for False
                    Positive Rate. Hover any bar for details.
                  </p>
                </div>
              );
            })()}

            <div className="overflow-x-auto rounded-lg border border-border-subtle/60">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="bg-surface-container text-text-muted uppercase text-[10px]">
                  <tr>
                    <th className="px-3 py-2">Metric</th>
                    <th className="px-3 py-2">Rule-Only Baseline</th>
                    <th className="px-3 py-2 text-primary">TrailGuard Hybrid</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle/40 bg-surface-container-low">
                  <tr>
                    <td className="px-3 py-2 text-text-secondary">Precision / Recall / F1</td>
                    <td className="px-3 py-2 tabular-nums">
                      {pct(benchmark.rule_only_baseline.precision)} / {pct(benchmark.rule_only_baseline.recall)} / {pct(benchmark.rule_only_baseline.f1_score)}
                    </td>
                    <td className="px-3 py-2 text-status-operational font-semibold tabular-nums">
                      {pct(benchmark.trailguard_hybrid.precision)} / {pct(benchmark.trailguard_hybrid.recall)} / {pct(benchmark.trailguard_hybrid.f1_score)}
                    </td>
                  </tr>
                  <tr>
                    <td className="px-3 py-2 text-text-secondary">False Positive Rate (FPR)</td>
                    <td className="px-3 py-2 tabular-nums text-severity-high">
                      {pct(benchmark.rule_only_baseline.false_positive_rate)} ({benchmark.rule_only_baseline.false_positives} FP)
                    </td>
                    <td className="px-3 py-2 tabular-nums text-status-operational font-semibold">
                      {pct(benchmark.trailguard_hybrid.false_positive_rate)} ({benchmark.trailguard_hybrid.false_positives} FP)
                    </td>
                  </tr>
                  <tr>
                    <td className="px-3 py-2 text-text-secondary">Alerts → Incidents</td>
                    <td className="px-3 py-2 tabular-nums">
                      {benchmark.rule_only_baseline.alerts_generated} alerts ({benchmark.rule_only_baseline.incidents_created} ungrouped)
                    </td>
                    <td className="px-3 py-2 tabular-nums text-primary font-semibold">
                      {benchmark.trailguard_hybrid.alerts_generated} alerts → {benchmark.trailguard_hybrid.incidents_created} incidents ({benchmark.trailguard_hybrid.alert_reduction_pct}% reduction)
                    </td>
                  </tr>
                  <tr>
                    <td className="px-3 py-2 text-text-secondary">MTTD (per event) / Tier-1 MTTR</td>
                    <td className="px-3 py-2 tabular-nums">
                      {benchmark.rule_only_baseline.mttd_ms_per_event} ms / Manual only
                    </td>
                    <td className="px-3 py-2 tabular-nums">
                      {benchmark.trailguard_hybrid.mttd_ms_per_event} ms / {benchmark.trailguard_hybrid.mttr_tier1_auto_ms} ms ({benchmark.trailguard_hybrid.tier1_auto_actions_executed} Tier-1 auto, {benchmark.trailguard_hybrid.tier2_human_approvals_staged} Tier-2 gated)
                    </td>
                  </tr>
                  <tr>
                    <td className="px-3 py-2 text-text-secondary">Est. Analyst Effort</td>
                    <td className="px-3 py-2 tabular-nums">
                      {benchmark.manual_triage_baseline.estimated_analyst_minutes} min
                    </td>
                    <td className="px-3 py-2 tabular-nums text-status-operational font-semibold">
                      {benchmark.trailguard_hybrid.estimated_analyst_minutes} min ({benchmark.trailguard_hybrid.estimated_effort_reduction_pct}% lower)
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p className="font-mono text-[10px] text-text-muted">
              {benchmark.manual_triage_baseline.assumption_note} {benchmark.trailguard_hybrid.recovery_time_note}
            </p>

            {/* Adversarial Robustness */}
            {benchmark.adversarial_robustness ? (
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 pt-1">
                {[
                  {
                    label: 'Prompt Injections',
                    val: `${benchmark.adversarial_robustness.prompt_injections_blocked}/${benchmark.adversarial_robustness.prompt_injections_tested} blocked`,
                    ok:
                      benchmark.adversarial_robustness.prompt_injections_blocked ===
                      benchmark.adversarial_robustness.prompt_injections_tested,
                  },
                  {
                    label: 'Delimiter Escapes',
                    val: `${benchmark.adversarial_robustness.delimiter_escapes_blocked} neutralized`,
                    ok: benchmark.adversarial_robustness.delimiter_escapes_blocked >= 1,
                  },
                  {
                    label: 'Misleading Benign',
                    val: `${benchmark.adversarial_robustness.misleading_benign_override_caught} caught`,
                    ok: benchmark.adversarial_robustness.misleading_benign_override_caught >= 1,
                  },
                  {
                    label: 'Missing Evidence',
                    val: `${benchmark.adversarial_robustness.missing_evidence_flagged} flagged`,
                    ok: benchmark.adversarial_robustness.missing_evidence_flagged >= 1,
                  },
                  {
                    label: 'Citation Guard',
                    val: `${benchmark.adversarial_robustness.hallucinated_citations_rejected} fake rejected`,
                    ok: benchmark.adversarial_robustness.citation_guard_passed,
                  },
                ].map((c) => (
                  <div
                    key={c.label}
                    className={`p-2.5 rounded-lg border font-mono text-[10px] flex flex-col gap-1 ${
                      c.ok
                        ? 'bg-status-operational/5 border-status-operational/30 text-status-operational'
                        : 'bg-severity-critical/5 border-severity-critical/30 text-severity-critical'
                    }`}
                  >
                    <span className="uppercase opacity-80">{c.label}</span>
                    <span className="text-[11px] font-semibold">{c.val}</span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-3 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
                Adversarial guardrail checks were not included in this benchmark report.
              </div>
            )}
          </div>
        ) : (
          <div className="p-4 rounded-lg bg-surface-container-low font-mono text-[11px] text-text-muted">
            No benchmark run recorded yet. Click <span className="text-text-primary font-semibold">Run Benchmark</span> (signed in as Analyst/Admin) to generate measured results.
          </div>
        )}
      </div>

      {/* Scenarios + Tiered Response + Public Dataset */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
          <h3 className="text-[15px] font-semibold text-text-primary">
            Simulated attack scenario replay
          </h3>
          <p className="text-[12px] text-text-secondary">
            Replays test event sequences through your backend so you can see detection, correlation,
            and response behavior safely.
          </p>
          <div className="flex flex-col gap-2">
            {scenarios.length === 0 ? (
              <span className="font-mono text-[11px] text-text-muted">
                No scenarios returned by backend.
              </span>
            ) : (
              scenarios.map((sc) => (
                <div
                  key={sc.id}
                  className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/50 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-text-primary">{sc.title}</div>
                    <div className="font-mono text-[10px] text-text-muted">
                      {sc.event_count} events · MITRE: {sc.mitre_stages.join(', ')}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!canMutate || runningScenario !== null}
                    onClick={() => void handleRunScenario(sc.id)}
                    className="px-2.5 py-1.5 rounded bg-primary text-on-primary font-mono text-[10px] font-semibold hover:bg-secondary disabled:opacity-50 shrink-0"
                  >
                    {runningScenario === sc.id ? 'Replaying...' : 'Replay'}
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[15px] font-semibold text-text-primary">
              Tiered Response &amp; ML Dataset Status
            </h3>
            {tiers && (
              <span className="font-mono text-[10px] text-primary">
                {tiers.tier1_total_executed} Tier-1 auto · {tiers.tier2_pending_approvals} Tier-2 gated
              </span>
            )}
          </div>

          {tiers && tiers.host_watchlists.length > 0 ? (
            <div className="flex flex-col gap-1.5 font-mono text-[11px]">
              {tiers.host_watchlists.slice(0, 4).map((w) => (
                <div
                  key={w.host}
                  className="p-2 rounded bg-surface-container-low flex items-center justify-between gap-2"
                >
                  <span className="text-text-primary font-semibold truncate">{w.host}</span>
                  <span className="text-secondary text-[10px] shrink-0">
                    LOG: {w.logging_level} · {w.tags.join(', ') || 'watched'}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="font-mono text-[11px] text-text-muted">
              No active Tier-1 host watchlists yet.
            </div>
          )}

          <div className="p-3 rounded-lg bg-surface-container-low border border-border-subtle/40 font-mono text-[11px] flex flex-col gap-1">
            <span className="text-text-muted uppercase text-[10px]">
              Public Dataset Evaluation (CICIDS-2017 / UNSW-NB15)
            </span>
            {mlBench ? (
              <span className="text-text-primary">
                Source: {String(mlBench.dataset_name ?? mlBench.evaluation_type ?? 'synthetic')} ·
                Precision {Number(mlBench.precision ?? 0).toFixed(2)} · Recall{' '}
                {Number(mlBench.recall ?? 0).toFixed(2)} · FPR{' '}
                {Number(mlBench.false_positive_rate ?? 0).toFixed(2)}
                {mlBench.is_synthetic_benchmark ? ' (synthetic holdout)' : ' (public CSV)'}
              </span>
            ) : (
              <span className="text-text-muted">
                Run backend/scripts/train_public_dataset.py with a CICIDS-2017 or UNSW-NB15 CSV to record public dataset metrics.
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
