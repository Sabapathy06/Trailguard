import React, { useEffect, useRef } from 'react';

interface ConfirmActionModalProps {
  open: boolean;
  title: string;
  operationLabel: string;
  target: string;
  modeLabel: string;
  consequences: string;
  confirmLabel: string;
  reversibleLabel?: string;
  requiredPermissionLabel?: string;
  tone?: 'warning' | 'critical';
  submitting?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export const ConfirmActionModal: React.FC<ConfirmActionModalProps> = ({
  open,
  title,
  operationLabel,
  target,
  modeLabel,
  consequences,
  confirmLabel,
  reversibleLabel = 'Yes — reversible via rollback when supported by the backend',
  requiredPermissionLabel = 'Administrator role required',
  tone = 'warning',
  submitting = false,
  onConfirm,
  onCancel,
}) => {
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    cancelBtnRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        onCancel();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, submitting, onCancel]);

  if (!open) return null;

  const isCritical = tone === 'critical';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      onClick={() => {
        if (!submitting) onCancel();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-action-title"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-lg rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden max-h-[90vh] flex flex-col"
      >
        <div className="flex items-center justify-between px-5 py-3.5 bg-surface-container-low border-b border-border-subtle">
          <div className="flex items-center gap-2">
            <span
              className={`material-symbols-outlined text-[20px] ${
                isCritical ? 'text-severity-critical' : 'text-severity-high'
              }`}
            >
              warning
            </span>
            <h2
              id="confirm-action-title"
              className="text-[15px] font-semibold text-text-primary"
            >
              {title}
            </h2>
          </div>
          <button
            type="button"
            disabled={submitting}
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="p-1.5 rounded-lg text-text-muted hover:text-text-primary hover:bg-surface-hover disabled:opacity-50"
          >
            <span className="material-symbols-outlined text-[18px]">close</span>
          </button>
        </div>

        <div className="p-5 flex flex-col gap-4 overflow-y-auto">
          <p className="text-[13px] text-text-secondary leading-relaxed">
            Please review the details below before continuing. Nothing changes until you confirm.
          </p>

          <dl className="flex flex-col divide-y divide-border-subtle/70 rounded-lg bg-surface-container-low border border-border-subtle text-[13px] overflow-hidden">
            <div className="px-4 py-3 flex flex-col gap-1">
              <dt className="text-text-muted text-[12px] font-medium">
                1. What action will occur?
              </dt>
              <dd className="text-text-primary font-semibold break-words">
                {operationLabel}
              </dd>
            </div>
            <div className="px-4 py-3 flex flex-col gap-1">
              <dt className="text-text-muted text-[12px] font-medium">
                2. Which target will be affected?
              </dt>
              <dd className="text-secondary font-mono text-[12px] font-semibold break-words">
                {target}
              </dd>
            </div>
            <div className="px-4 py-3 flex flex-col gap-1">
              <dt className="text-text-muted text-[12px] font-medium">
                3. What are the expected consequences?
              </dt>
              <dd className="text-text-secondary text-[13px] leading-relaxed">
                {consequences}
              </dd>
            </div>
            <div className="px-4 py-3 flex flex-col gap-1">
              <dt className="text-text-muted text-[12px] font-medium">
                4. What is the execution mode?
              </dt>
              <dd>
                <span
                  className={`inline-flex items-center gap-1.5 text-[12px] font-semibold ${
                    isCritical ? 'text-severity-critical' : 'text-severity-high'
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      isCritical ? 'bg-severity-critical' : 'bg-severity-high'
                    }`}
                  />
                  {modeLabel}
                </span>
              </dd>
            </div>
            <div className="px-4 py-3 flex flex-col gap-1 bg-surface-container/50">
              <dt className="text-text-muted text-[12px] font-medium">
                5. Can the action be reversed?
              </dt>
              <dd className="text-text-primary text-[13px] font-medium leading-relaxed">
                {reversibleLabel}
              </dd>
            </div>
            <div className="px-4 py-3 flex flex-col gap-1">
              <dt className="text-text-muted text-[12px] font-medium">
                6. What role is required?
              </dt>
              <dd className="text-text-primary text-[12px] font-semibold">
                {requiredPermissionLabel}
              </dd>
            </div>
          </dl>

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              ref={cancelBtnRef}
              type="button"
              disabled={submitting}
              onClick={onCancel}
              className="px-4 py-2 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover text-[13px] font-medium transition-colors disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={onConfirm}
              className={`px-4 py-2 rounded-lg text-[13px] font-semibold transition-colors disabled:opacity-60 ${
                isCritical
                  ? 'bg-severity-critical text-white hover:opacity-90'
                  : 'bg-primary text-on-primary hover:bg-secondary'
              }`}
            >
              {submitting ? 'Processing...' : confirmLabel}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
