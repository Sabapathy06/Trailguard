import React, { useEffect, useRef } from 'react';

interface ConfirmActionModalProps {
  open: boolean;
  title: string;
  operationLabel: string;
  target: string;
  modeLabel: string;
  consequences: string;
  confirmLabel: string;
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
        className="w-full max-w-lg rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden"
      >
        <div className="flex items-center justify-between px-5 py-3.5 bg-surface-container-low border-b border-border-subtle">
          <div className="flex items-center gap-2">
            <span
              className={`material-symbols-outlined text-[18px] ${
                isCritical ? 'text-severity-critical' : 'text-severity-high'
              }`}
            >
              warning
            </span>
            <h2
              id="confirm-action-title"
              className="font-mono text-[12px] font-semibold uppercase tracking-wider text-text-primary"
            >
              {title}
            </h2>
          </div>
          <button
            type="button"
            disabled={submitting}
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="p-1 rounded text-text-muted hover:text-text-primary disabled:opacity-50"
          >
            <span className="material-symbols-outlined text-[18px]">close</span>
          </button>
        </div>

        <div className="p-5 flex flex-col gap-4">
          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-3.5 rounded-lg bg-surface-container-low border border-border-subtle font-mono text-[11px]">
            <div className="sm:col-span-2">
              <dt className="text-text-muted uppercase text-[10px]">Operation</dt>
              <dd className="text-text-primary font-semibold mt-0.5 break-words">
                {operationLabel}
              </dd>
            </div>
            <div>
              <dt className="text-text-muted uppercase text-[10px]">Target Asset</dt>
              <dd className="text-secondary font-semibold mt-0.5 break-words">{target}</dd>
            </div>
            <div>
              <dt className="text-text-muted uppercase text-[10px]">Execution Mode</dt>
              <dd
                className={`font-semibold mt-0.5 ${
                  isCritical ? 'text-severity-critical' : 'text-severity-high'
                }`}
              >
                {modeLabel}
              </dd>
            </div>
          </dl>

          <p className="text-[12px] text-text-secondary leading-relaxed">{consequences}</p>

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              ref={cancelBtnRef}
              type="button"
              disabled={submitting}
              onClick={onCancel}
              className="px-3.5 py-2 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary font-mono text-[11px] font-semibold transition-colors disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={onConfirm}
              className={`px-4 py-2 rounded-lg font-mono text-[11px] font-semibold transition-colors disabled:opacity-60 ${
                isCritical
                  ? 'bg-severity-critical text-white hover:opacity-90'
                  : 'bg-primary text-on-primary hover:bg-secondary'
              }`}
            >
              {submitting ? 'Executing...' : confirmLabel}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
