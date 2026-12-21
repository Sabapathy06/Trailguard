import React, { useEffect, useRef, useState } from 'react';
import { NavSection } from '../types/soc';
import { ONBOARDING_STEPS } from '../utils/uxHelpers';

interface OnboardingTourProps {
  open: boolean;
  onClose: (markCompleted: boolean) => void;
  onNavigate: (section: NavSection) => void;
}

const SECTION_OVERVIEW: Array<{ section: NavSection; label: string; summary: string }> = [
  { section: 'dashboard', label: 'Dashboard', summary: 'Overview & priorities' },
  { section: 'threat-detection', label: 'Alerts', summary: 'Detected events' },
  { section: 'incidents', label: 'Incidents', summary: 'Cases & timelines' },
  { section: 'ai-investigation', label: 'AI Investigation', summary: 'Evidence & analysis' },
  { section: 'response-queue', label: 'Response Queue', summary: 'Approvals & actions' },
  { section: 'log-management', label: 'Log Management', summary: 'Raw & readable logs' },
  { section: 'performance', label: 'Performance', summary: 'Health & benchmarks' },
  { section: 'audit-trail', label: 'Audit Trail', summary: 'Action history' },
  { section: 'settings', label: 'Settings', summary: 'Account & setup' },
];

export const OnboardingTour: React.FC<OnboardingTourProps> = ({
  open,
  onClose,
  onNavigate,
}) => {
  const [stepIdx, setStepIdx] = useState(0);
  const [viewMode, setViewMode] = useState<'tour' | 'sections'>('tour');
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setStepIdx(0);
    setViewMode('tour');
    closeBtnRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const step = ONBOARDING_STEPS[stepIdx] ?? ONBOARDING_STEPS[0];
  const isFirst = stepIdx === 0;
  const isLast = stepIdx === ONBOARDING_STEPS.length - 1;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      onClick={() => onClose(false)}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="onboarding-tour-title"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden max-h-[90vh] flex flex-col"
      >
        <div className="flex items-center justify-between gap-3 px-5 py-4 bg-surface-container-low border-b border-border-subtle">
          <div className="min-w-0">
            <h2
              id="onboarding-tour-title"
              className="text-[16px] font-semibold text-text-primary leading-snug"
            >
              Getting started with TrailGuard
            </h2>
            <p className="text-[12px] text-text-secondary mt-0.5">
              A quick walkthrough of the workspace. You can reopen this anytime from Help.
            </p>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={() => onClose(false)}
            aria-label="Close guide"
            className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-surface-hover shrink-0"
          >
            <span className="material-symbols-outlined text-[20px]">close</span>
          </button>
        </div>

        <div className="px-5 pt-4 flex items-center gap-2 border-b border-border-subtle pb-3">
          <button
            type="button"
            onClick={() => setViewMode('tour')}
            className={`px-3 py-1.5 rounded-lg text-[12px] font-medium transition-colors whitespace-nowrap ${
              viewMode === 'tour'
                ? 'bg-primary text-on-primary'
                : 'bg-surface-container-low text-text-secondary hover:text-text-primary'
            }`}
          >
            Guided tour (7 steps)
          </button>
          <button
            type="button"
            onClick={() => setViewMode('sections')}
            className={`px-3 py-1.5 rounded-lg text-[12px] font-medium transition-colors whitespace-nowrap ${
              viewMode === 'sections'
                ? 'bg-primary text-on-primary'
                : 'bg-surface-container-low text-text-secondary hover:text-text-primary'
            }`}
          >
            All 9 sections
          </button>
        </div>

        <div className="p-5 overflow-y-auto flex-1">
          {viewMode === 'tour' ? (
            <div className="flex flex-col gap-4">
              <div className="flex items-center justify-between gap-2 text-[12px] text-text-muted">
                <span className="tabular-nums">
                  Step {step.stepNumber} of {ONBOARDING_STEPS.length}
                </span>
                <span>Section: {step.sectionLabel}</span>
              </div>

              <div className="w-full h-1.5 rounded-full bg-surface-container overflow-hidden">
                <div
                  className="h-full bg-primary transition-all duration-200"
                  style={{ width: `${((stepIdx + 1) / ONBOARDING_STEPS.length) * 100}%` }}
                />
              </div>

              <div className="py-2 flex flex-col gap-2">
                <h3 className="text-[20px] font-semibold text-text-primary">{step.title}</h3>
                <p className="text-[14px] text-text-secondary leading-relaxed">{step.description}</p>
                <div className="mt-2 p-3 rounded-lg bg-surface-container-low border border-border-subtle text-[13px] text-text-secondary">
                  <strong className="text-text-primary font-semibold">Tip: </strong>
                  {step.tip}
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => {
                    onNavigate(step.section);
                    onClose(false);
                  }}
                  className="px-3 py-2 rounded-lg bg-surface-container-low border border-border-subtle text-[12px] font-medium text-primary hover:bg-surface-hover transition-colors"
                >
                  Open {step.sectionLabel}
                </button>
                <div className="flex items-center gap-1.5">
                  {ONBOARDING_STEPS.map((s, idx) => (
                    <button
                      key={s.id}
                      type="button"
                      aria-label={`Go to step ${s.stepNumber}: ${s.title}`}
                      onClick={() => setStepIdx(idx)}
                      className={`h-2 rounded-full transition-all ${
                        idx === stepIdx ? 'w-5 bg-primary' : 'w-2 bg-surface-container-high hover:bg-text-muted'
                      }`}
                    />
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {SECTION_OVERVIEW.map((item) => (
                <button
                  key={item.section}
                  type="button"
                  onClick={() => {
                    onNavigate(item.section);
                    onClose(true);
                  }}
                  className="p-3 rounded-lg bg-surface-container-low border border-border-subtle hover:bg-surface-hover text-left transition-colors flex flex-col gap-1"
                >
                  <span className="text-[13px] font-semibold text-text-primary">{item.label}</span>
                  <span className="text-[12px] text-text-secondary">{item.summary}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="px-5 py-3.5 bg-surface-container-low border-t border-border-subtle flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => onClose(true)}
            className="text-[12px] text-text-secondary hover:text-text-primary font-medium"
          >
            Skip &amp; don&apos;t show automatically
          </button>

          {viewMode === 'tour' ? (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={isFirst}
                onClick={() => setStepIdx((i) => Math.max(0, i - 1))}
                className="px-3.5 py-2 rounded-lg bg-surface-container text-text-primary text-[12px] font-medium hover:bg-surface-hover disabled:opacity-45"
              >
                Back
              </button>
              {isLast ? (
                <button
                  type="button"
                  onClick={() => onClose(true)}
                  className="px-4 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
                >
                  Finish guide
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setStepIdx((i) => Math.min(ONBOARDING_STEPS.length - 1, i + 1))}
                  className="px-4 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
                >
                  Next step
                </button>
              )}
            </div>
          ) : (
            <button
              type="button"
              onClick={() => onClose(true)}
              className="px-4 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:bg-secondary transition-colors"
            >
              Done
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
