import React, { useEffect, useState } from 'react';
import { AuthSession, AuthStatus } from '../types/soc';

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
  authStatus: AuthStatus | null;
  authSession: AuthSession | null;
  authSupported: boolean;
  backendConnected?: boolean;
  apiConfigured?: boolean;
  onBootstrap: (payload: {
    username: string;
    password: string;
    display_name: string;
  }) => Promise<string | null>;
  onLogin: (payload: { username: string; password: string }) => Promise<string | null>;
  onLogout: () => void;
}

export const AuthModal: React.FC<AuthModalProps> = ({
  open,
  onClose,
  authStatus,
  authSession,
  authSupported,
  backendConnected = true,
  apiConfigured = true,
  onBootstrap,
  onLogin,
  onLogout,
}) => {
  const [username, setUsername] = useState(authStatus?.bootstrap_required ? 'admin' : '');
  const [displayName, setDisplayName] = useState('SOC Lead Admin');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isBootstrap = Boolean(authStatus?.bootstrap_required);

  useEffect(() => {
    if (open && isBootstrap && !username) {
      setUsername('admin');
    }
    if (open) {
      setError(null);
    }
  }, [open, isBootstrap, username]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const err = isBootstrap
        ? await onBootstrap({
            username: username.trim(),
            password,
            display_name: displayName.trim() || 'SOC Lead Admin',
          })
        : await onLogin({ username: username.trim(), password });
      if (err) {
        setError(err);
      } else {
        setPassword('');
        onClose();
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="SOC Analyst Authentication"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden"
      >
        <div className="flex items-center justify-between px-5 py-3.5 bg-surface-container-low border-b border-border-subtle">
          <div className="flex items-center gap-2">
            <span className="material-symbols-outlined text-primary text-[18px]">
              verified_user
            </span>
            <span className="font-mono text-[12px] text-primary font-semibold uppercase">
              {authSession
                ? 'Active Analyst Session'
                : isBootstrap
                  ? 'First-Run Admin Bootstrap'
                  : 'SOC Analyst Sign-In'}
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close authentication modal"
            className="p-1 rounded text-text-muted hover:text-text-primary"
          >
            <span className="material-symbols-outlined text-[18px]">close</span>
          </button>
        </div>

        {authSession ? (
          <div className="p-5 flex flex-col gap-4">
            <div className="p-3.5 rounded-lg bg-surface-container-low border border-border-subtle flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] text-text-muted">OPERATOR</span>
                <span className="px-2 py-0.5 rounded bg-status-operational/15 text-status-operational font-mono text-[10px] font-semibold uppercase">
                  {authSession.user.role}
                </span>
              </div>
              <span className="text-[15px] font-semibold text-text-primary">
                {authSession.user.display_name}
              </span>
              <span className="font-mono text-[11px] text-secondary">
                @{authSession.user.username} · {authSession.user.user_id}
              </span>
            </div>
            <p className="text-[12px] text-text-secondary">
              Bearer token is stored in this browser tab&apos;s sessionStorage so page refreshes keep
              you signed in, and is cleared on sign-out or when the tab closes.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                className="px-3 py-1.5 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary text-[12px]"
              >
                Keep Session
              </button>
              <button
                type="button"
                onClick={() => {
                  onLogout();
                  onClose();
                }}
                className="px-4 py-1.5 rounded-lg bg-severity-critical/15 text-severity-critical border border-severity-critical/30 font-mono text-[11px] font-semibold hover:bg-severity-critical/25"
              >
                Sign Out
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="p-5 flex flex-col gap-3.5">
            {!apiConfigured ? (
              <div
                role="status"
                className="p-2.5 rounded-lg bg-severity-medium/10 border border-severity-medium/30 text-[11px] text-severity-medium"
              >
                No FastAPI backend URL is configured. Set your backend URL in Settings, then sign
                in.
              </div>
            ) : !authSupported ? (
              <div
                role="status"
                className="p-2.5 rounded-lg bg-severity-medium/10 border border-severity-medium/30 text-[11px] text-severity-medium"
              >
                Sign-in is unavailable because the connected backend does not expose /api/auth
                endpoints (HTTP 404).
              </div>
            ) : !backendConnected ? (
              <div
                role="status"
                className="p-2.5 rounded-lg bg-secondary/10 border border-secondary/30 text-[11px] text-secondary"
              >
                Backend is waking up or temporarily unreachable. You can still submit your
                credentials to retry sign-in automatically.
              </div>
            ) : null}
            <p className="text-[12px] text-text-secondary leading-relaxed">
              {isBootstrap
                ? 'No users are configured yet. Create the initial administrator account to unlock alert triage, incident mutations, ML training, dry-run SOAR approval, and /api/audit.'
                : 'Authenticate with your TrailGuard operator credentials to enable analyst mutations and inspect /api/audit logs.'}
            </p>

            {error && (
              <div
                role="alert"
                className="p-2.5 rounded-lg bg-severity-critical/10 border border-severity-critical/30 font-mono text-[11px] text-severity-critical"
              >
                {error}
              </div>
            )}

            <label className="flex flex-col gap-1">
              <span className="font-mono text-[11px] text-text-secondary">Username</span>
              <input
                type="text"
                required
                minLength={3}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="e.g., admin"
                className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
              />
            </label>

            {isBootstrap && (
              <label className="flex flex-col gap-1">
                <span className="font-mono text-[11px] text-text-secondary">Display Name</span>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                />
              </label>
            )}

            <label className="flex flex-col gap-1">
              <span className="font-mono text-[11px] text-text-secondary">
                Password {isBootstrap ? '(min 8 chars)' : ''}
              </span>
              <input
                type="password"
                required
                minLength={isBootstrap ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
              />
            </label>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="px-3 py-1.5 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary text-[12px]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting || !apiConfigured || !authSupported}
                className="px-4 py-1.5 rounded-lg bg-primary text-on-primary font-semibold text-[12px] hover:bg-secondary transition-colors disabled:opacity-60"
              >
                {submitting
                  ? 'Authenticating...'
                  : isBootstrap
                    ? 'Create Admin & Sign In'
                    : 'Sign In'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
