import React from 'react';
import { CapabilityState, CapabilityStatusItem } from '../types/soc';

interface CapabilityStatusPanelProps {
  capabilities: CapabilityStatusItem[];
  title?: string;
  subtitle?: string;
  compact?: boolean;
  isLoading?: boolean;
  onRefresh?: () => void;
  lastSynced?: string | null;
}

const STATE_META: Record<
  CapabilityState,
  { label: string; badgeClass: string; dotClass: string }
> = {
  operational: {
    label: 'Operational',
    badgeClass: 'bg-status-operational/15 text-status-operational border-status-operational/30',
    dotClass: 'bg-status-operational',
  },
  degraded: {
    label: 'Degraded',
    badgeClass: 'bg-severity-high/15 text-severity-high border-severity-high/30',
    dotClass: 'bg-severity-high',
  },
  unavailable: {
    label: 'Unavailable',
    badgeClass: 'bg-severity-critical/15 text-severity-critical border-severity-critical/30',
    dotClass: 'bg-severity-critical',
  },
  not_configured: {
    label: 'Not configured',
    badgeClass: 'bg-surface-container text-text-secondary border-border-subtle',
    dotClass: 'bg-text-muted',
  },
  auth_required: {
    label: 'Auth required',
    badgeClass: 'bg-severity-medium/15 text-severity-medium border-severity-medium/30',
    dotClass: 'bg-severity-medium',
  },
  unknown: {
    label: 'Unknown',
    badgeClass: 'bg-surface-container text-text-muted border-border-subtle',
    dotClass: 'bg-text-muted',
  },
};

export const CapabilityStatusPanel: React.FC<CapabilityStatusPanelProps> = ({
  capabilities,
  title = 'Live Platform Capabilities',
  subtitle = 'Status derived strictly from active FastAPI responses — never inferred from configuration alone.',
  compact = false,
  isLoading = false,
  onRefresh,
  lastSynced = null,
}) => {
  const operationalCount = capabilities.filter((c) => c.state === 'operational').length;

  return (
    <section
      aria-label={title}
      className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-3"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <h2 className="text-[16px] font-semibold text-text-primary">{title}</h2>
            <span className="font-mono text-[11px] font-semibold px-2 py-0.5 rounded bg-surface-container-low text-primary tabular-nums">
              {operationalCount} / {capabilities.length} operational
            </span>
          </div>
          {!compact && <p className="text-[12px] text-text-secondary mt-0.5">{subtitle}</p>}
        </div>
        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          {lastSynced && (
            <span className="font-mono text-[10px] text-text-muted tabular-nums">
              Synced {lastSynced}
            </span>
          )}
          {onRefresh && (
            <button
              type="button"
              disabled={isLoading}
              onClick={onRefresh}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface-container-low border border-border-subtle font-mono text-[11px] font-semibold text-text-secondary hover:text-primary hover:bg-surface-hover transition-colors disabled:opacity-50"
            >
              <span
                className={`material-symbols-outlined text-[14px] ${isLoading ? 'animate-spin text-primary' : ''}`}
              >
                sync
              </span>
              <span>{isLoading ? 'Checking...' : 'Refresh'}</span>
            </button>
          )}
        </div>
      </div>

      {isLoading && capabilities.length === 0 ? (
        <div
          aria-busy="true"
          className={`grid gap-2.5 ${
            compact ? 'grid-cols-1 sm:grid-cols-2 lg:grid-cols-5' : 'grid-cols-1 md:grid-cols-2'
          }`}
        >
          {[0, 1, 2, 3].map((idx) => (
            <div key={idx} className="h-16 rounded-lg bg-surface-container-low animate-pulse" />
          ))}
        </div>
      ) : (
        <div
          className={`grid gap-2.5 ${
            compact ? 'grid-cols-1 sm:grid-cols-2 lg:grid-cols-5' : 'grid-cols-1 md:grid-cols-2'
          }`}
        >
          {capabilities.map((cap) => {
            const meta = STATE_META[cap.state];
            return (
              <div
                key={cap.id}
                className={`rounded-lg bg-surface-container-low border border-border-subtle/70 flex flex-col justify-between gap-1.5 ${
                  compact ? 'p-3' : 'p-3.5'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-[13px] font-semibold text-text-primary leading-snug">
                    {cap.label}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 text-[11px] font-semibold whitespace-nowrap shrink-0 ${meta.badgeClass.split(' ').find((c) => c.startsWith('text-')) ?? 'text-text-secondary'}`}
                  >
                    <span className={`w-1.5 h-1.5 rounded-full ${meta.dotClass}`} />
                    {meta.label}
                  </span>
                </div>
                <span
                  className={`text-[12px] text-text-secondary leading-relaxed ${
                    compact ? 'line-clamp-2' : 'break-words'
                  }`}
                  title={cap.detail}
                >
                  {cap.detail}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
