import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AuthSession, AuthStatus } from '../types/soc';
import {
  evaluatePasswordStrength,
  parseTokenExpiryDisplay,
  validateEmailFormat,
  validateUsername,
} from '../utils/authHelpers';

export type AuthModalView = 'login' | 'signup' | 'forgot';

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
  authStatus: AuthStatus | null;
  authSession: AuthSession | null;
  authSupported: boolean;
  initialView?: AuthModalView;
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
  initialView = 'login',
  onBootstrap,
  onLogin,
  onLogout,
}) => {
  const [view, setView] = useState<AuthModalView>(initialView);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('SOC Lead Admin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [acceptedTerms, setAcceptedTerms] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());
  const bootstrapPrefilledRef = useRef(false);

  const isBootstrap = !authSession && Boolean(authStatus?.bootstrap_required);
  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);
  const expiryInfo = useMemo(
    () => parseTokenExpiryDisplay(authSession?.token, nowTick),
    [authSession?.token, nowTick]
  );

  // Reset transient state each time modal opens; prefill 'admin' once in bootstrap mode
  // without snapping back if the operator clears the field to type a custom username.
  useEffect(() => {
    if (!open) {
      bootstrapPrefilledRef.current = false;
      setPassword('');
      setConfirmPassword('');
      setShowPassword(false);
      setShowConfirmPassword(false);
      setError(null);
      setInfoNotice(null);
      return;
    }
    setView(initialView);
    setError(null);
    setInfoNotice(null);
    if (isBootstrap && !bootstrapPrefilledRef.current) {
      setUsername((prev) => prev || 'admin');
      bootstrapPrefilledRef.current = true;
    }
  }, [open, initialView, isBootstrap]);

  // Keep remaining session timer fresh while the active-session dialog is open.
  useEffect(() => {
    if (!open || !authSession) return;
    setNowTick(Date.now());
    const id = window.setInterval(() => setNowTick(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, [open, authSession]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, submitting, onClose]);

  if (!open) return null;

  const switchView = (next: AuthModalView) => {
    setView(next);
    setError(null);
    setInfoNotice(null);
    setPassword('');
    setConfirmPassword('');
    setShowPassword(false);
    setShowConfirmPassword(false);
  };

  const handleLoginOrBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfoNotice(null);

    const userErr = validateUsername(username, isBootstrap ? 'create' : 'login');
    if (userErr) {
      setError(userErr);
      return;
    }
    if (!password) {
      setError('Password is required.');
      return;
    }
    if (isBootstrap) {
      if (displayName.trim().length < 2) {
        setError('Full name must be at least 2 characters.');
        return;
      }
      if (!strength.meetsBackendMinimum) {
        setError('Password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
      if (!acceptedTerms) {
        setError('Please acknowledge the security policy and privacy notice before continuing.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const err = isBootstrap
        ? await onBootstrap({
            username: username.trim().toLowerCase(),
            password,
            display_name: displayName.trim(),
          })
        : await onLogin({
            username: username.trim().toLowerCase(),
            password,
          });
      if (err) {
        setError(err);
      } else {
        setPassword('');
        setConfirmPassword('');
        onClose();
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleSignUpRequestSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfoNotice(null);

    if (displayName.trim().length < 2) {
      setError('Full name must be at least 2 characters.');
      return;
    }
    const emailErr = validateEmailFormat(email);
    if (emailErr) {
      setError(emailErr);
      return;
    }
    const userErr = validateUsername(username, 'create');
    if (userErr) {
      setError(userErr);
      return;
    }
    if (!strength.meetsBackendMinimum) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    if (!acceptedTerms) {
      setError('You must agree to the terms of use and privacy policy.');
      return;
    }

    // Never simulate registration or show fake success when the backend lacks POST /api/auth/register.
    setPassword('');
    setConfirmPassword('');
    setInfoNotice(
      'Your input passed client validation, but no account was created because this backend does not yet provide public self-registration, email verification, or pending-approval endpoints. Ask a TrailGuard Administrator to create your individual account in Settings -> Admin Account Provisioning.'
    );
  };

  const handleForgotPasswordSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfoNotice(null);

    const trimmed = email.trim();
    if (!trimmed) {
      setError('Enter your username or email address.');
      return;
    }
    // Never pretend a reset email was sent when the backend lacks reset-token endpoints.
    setInfoNotice(
      'No reset email was sent. The connected FastAPI backend does not yet provide expiring, single-use password-reset endpoints. Contact your TrailGuard Administrator to regain access.'
    );
  };

  const modalTitle = authSession
    ? 'Active session & profile'
    : isBootstrap
      ? 'Set up administrator account'
      : view === 'signup'
        ? 'Request an individual account'
        : view === 'forgot'
          ? 'Password recovery'
          : 'Sign in to TrailGuard';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4 overflow-y-auto"
      onClick={() => {
        if (!submitting) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="SOC Analyst Authentication"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md my-auto rounded-xl bg-surface-card border border-border-active shadow-2xl overflow-hidden"
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-3.5 bg-surface-container-low border-b border-border-subtle">
          <div className="flex items-center gap-2 min-w-0">
            <span className="material-symbols-outlined text-primary text-[18px]" aria-hidden="true">
              {authSession ? 'account_circle' : view === 'forgot' ? 'lock_reset' : 'verified_user'}
            </span>
            <h2 className="text-[14px] text-text-primary font-semibold truncate">{modalTitle}</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            aria-label="Close authentication modal"
            className="p-1 rounded text-text-muted hover:text-text-primary disabled:opacity-50"
          >
            <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
              close
            </span>
          </button>
        </div>

        {/* Active session / profile view */}
        {authSession ? (
          <div className="p-5 flex flex-col gap-4">
            <div className="p-3.5 rounded-lg bg-surface-container-low border border-border-subtle flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-text-muted">OPERATOR PROFILE</span>
                <span className="px-2 py-0.5 rounded bg-status-operational/15 text-status-operational font-mono text-[10px] font-semibold uppercase">
                  {authSession.user.role}
                </span>
              </div>
              <span className="text-[15px] font-semibold text-text-primary">
                {authSession.user.display_name || authSession.user.username}
              </span>
              <span className="font-mono text-[11px] text-secondary">
                @{authSession.user.username} · {authSession.user.user_id}
              </span>
              <div className="pt-2 border-t border-border-subtle/60 flex items-center justify-between text-[11px]">
                <span className="text-text-muted">Session window</span>
                <span
                  className={
                    expiryInfo.isExpired
                      ? 'text-severity-critical font-semibold'
                      : expiryInfo.isExpiringSoon
                        ? 'text-severity-high font-semibold'
                        : 'text-text-secondary font-medium'
                  }
                >
                  {expiryInfo.formattedRemaining}
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-1.5 text-[12px] text-text-secondary leading-relaxed">
              <p>
                Bearer token is stored only in this tab&apos;s <span className="font-mono">sessionStorage</span>{' '}
                (never <span className="font-mono">localStorage</span>) and verified server-side via{' '}
                <span className="font-mono">/api/auth/me</span>.
              </p>
              <p className="text-[11px] text-text-muted">
                Signing out clears your session and privileged views in this browser immediately.
                Server-side token revocation and self-service password change are not yet exposed by
                the backend.
              </p>
            </div>

            <div className="flex justify-end gap-2 pt-1">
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
          <div className="p-5 flex flex-col gap-3.5 max-h-[82vh] overflow-y-auto">
            {/* Mode tabs (hidden during initial first-admin bootstrap) */}
            {!isBootstrap && (
              <div
                role="tablist"
                aria-label="Authentication options"
                className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-surface-container-low border border-border-subtle text-[12px]"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={view === 'login'}
                  onClick={() => switchView('login')}
                  className={`py-1.5 rounded-md font-medium transition-colors ${
                    view === 'login'
                      ? 'bg-surface-card text-text-primary shadow-sm border border-border-subtle/70'
                      : 'text-text-secondary hover:text-text-primary'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={view === 'signup'}
                  onClick={() => switchView('signup')}
                  className={`py-1.5 rounded-md font-medium transition-colors ${
                    view === 'signup'
                      ? 'bg-surface-card text-text-primary shadow-sm border border-border-subtle/70'
                      : 'text-text-secondary hover:text-text-primary'
                  }`}
                >
                  Sign Up
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={view === 'forgot'}
                  onClick={() => switchView('forgot')}
                  className={`py-1.5 rounded-md font-medium transition-colors ${
                    view === 'forgot'
                      ? 'bg-surface-card text-text-primary shadow-sm border border-border-subtle/70'
                      : 'text-text-secondary hover:text-text-primary'
                  }`}
                >
                  Recovery
                </button>
              </div>
            )}

            {!authSupported && (
              <div
                role="status"
                className="p-2.5 rounded-lg bg-severity-medium/10 border border-severity-medium/30 text-[11px] text-severity-medium"
              >
                Authentication endpoints returned 404/405 on this backend deployment. Connect a
                compatible FastAPI backend in Settings, then try again.
              </div>
            )}
            {authSupported && !authStatus && view === 'login' && (
              <div
                role="status"
                className="p-2.5 rounded-lg bg-surface-container-low border border-border-subtle text-[11px] text-text-secondary"
              >
                Backend status is still waking up or syncing; submitting credentials will contact{' '}
                <span className="font-mono">/api/auth/login</span> directly.
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="p-2.5 rounded-lg bg-severity-critical/10 border border-severity-critical/30 font-mono text-[11px] text-severity-critical"
              >
                {error}
              </div>
            )}
            {infoNotice && (
              <div
                role="status"
                className="p-2.5 rounded-lg bg-severity-medium/10 border border-severity-medium/30 text-[12px] text-text-primary leading-relaxed"
              >
                {infoNotice}
              </div>
            )}

            {/* SIGN IN or FIRST-RUN ADMIN BOOTSTRAP */}
            {(isBootstrap || view === 'login') && (
              <form onSubmit={handleLoginOrBootstrap} className="flex flex-col gap-3" noValidate>
                <p className="text-[12px] text-text-secondary leading-relaxed">
                  {isBootstrap
                    ? 'No accounts exist yet. Create the initial administrator account (role: Admin) to unlock RBAC management and protected SOC operations.'
                    : 'Sign in with your assigned TrailGuard username and password. (Email sign-in requires a backend schema update.)'}
                </p>

                <label className="flex flex-col gap-1">
                  <span className="font-mono text-[11px] text-text-secondary">Username</span>
                  <input
                    type="text"
                    required
                    minLength={isBootstrap ? 3 : 1}
                    maxLength={64}
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={isBootstrap ? 'e.g., admin' : 'Enter username'}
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
                      maxLength={100}
                      autoComplete="name"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                    />
                  </label>
                )}

                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="auth-modal-password"
                    className="font-mono text-[11px] text-text-secondary"
                  >
                    Password {isBootstrap ? '(min 8 chars)' : ''}
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id="auth-modal-password"
                      type={showPassword ? 'text' : 'password'}
                      required
                      minLength={isBootstrap ? 8 : 1}
                      maxLength={128}
                      autoComplete={isBootstrap ? 'new-password' : 'current-password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter password"
                      className="w-full pl-3 pr-10 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2 p-1 text-text-muted hover:text-text-primary"
                    >
                      <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                        {showPassword ? 'visibility_off' : 'visibility'}
                      </span>
                    </button>
                  </div>
                </div>

                {isBootstrap && (
                  <>
                    <PasswordStrengthMeter strength={strength} />
                    <div className="flex flex-col gap-1">
                      <label
                        htmlFor="auth-modal-bootstrap-confirm"
                        className="font-mono text-[11px] text-text-secondary"
                      >
                        Confirm Password
                      </label>
                      <div className="relative flex items-center">
                        <input
                          id="auth-modal-bootstrap-confirm"
                          type={showConfirmPassword ? 'text' : 'password'}
                          required
                          minLength={8}
                          maxLength={128}
                          autoComplete="new-password"
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="Re-enter password"
                          className="w-full pl-3 pr-10 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                        />
                        <button
                          type="button"
                          onClick={() => setShowConfirmPassword((prev) => !prev)}
                          aria-label={
                            showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                          }
                          className="absolute right-2 p-1 text-text-muted hover:text-text-primary"
                        >
                          <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                            {showConfirmPassword ? 'visibility_off' : 'visibility'}
                          </span>
                        </button>
                      </div>
                    </div>
                    <label className="flex items-start gap-2 text-[11px] text-text-secondary cursor-pointer">
                      <input
                        type="checkbox"
                        checked={acceptedTerms}
                        onChange={(e) => setAcceptedTerms(e.target.checked)}
                        className="mt-0.5 accent-primary"
                      />
                      <span>
                        I confirm this is authorized initial setup and agree to TrailGuard security
                        and privacy guidelines.
                      </span>
                    </label>
                  </>
                )}

                {!isBootstrap && (
                  <div className="flex items-center justify-between text-[11px]">
                    <button
                      type="button"
                      onClick={() => switchView('forgot')}
                      className="text-secondary hover:text-primary underline-offset-2 hover:underline"
                    >
                      Forgot password?
                    </button>
                    <button
                      type="button"
                      onClick={() => switchView('signup')}
                      className="text-secondary hover:text-primary underline-offset-2 hover:underline"
                    >
                      Need an account?
                    </button>
                  </div>
                )}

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
                    disabled={submitting || !authSupported}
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

            {/* SIGN UP / INDIVIDUAL ACCOUNT REQUEST (Honest Backend Limitation) */}
            {!isBootstrap && view === 'signup' && (
              <form onSubmit={handleSignUpRequestSubmit} className="flex flex-col gap-3" noValidate>
                <div className="p-2.5 rounded-lg bg-surface-container-low border border-border-subtle text-[11px] text-text-secondary leading-relaxed">
                  <strong className="text-text-primary">Self-registration unavailable on backend:</strong>{' '}
                  This backend supports Admin-provisioned individual accounts only (
                  <span className="font-mono">POST /api/auth/users</span>). Public sign-up, email
                  verification, and pending-approval queues require a backend update.
                </div>

                <label className="flex flex-col gap-1">
                  <span className="font-mono text-[11px] text-text-secondary">Full Name</span>
                  <input
                    type="text"
                    required
                    minLength={2}
                    maxLength={100}
                    autoComplete="name"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="e.g., Maya Patel"
                    className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                  />
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-mono text-[11px] text-text-secondary">Work Email</span>
                  <input
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@company.com"
                    className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                  />
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-mono text-[11px] text-text-secondary">
                    Preferred Username (3-64 chars)
                  </span>
                  <input
                    type="text"
                    required
                    minLength={3}
                    maxLength={64}
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="e.g., m.patel"
                    className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                  />
                </label>

                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="auth-modal-signup-password"
                    className="font-mono text-[11px] text-text-secondary"
                  >
                    Password (min 8 chars)
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id="auth-modal-signup-password"
                      type={showPassword ? 'text' : 'password'}
                      required
                      minLength={8}
                      maxLength={128}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Create a strong password"
                      className="w-full pl-3 pr-10 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2 p-1 text-text-muted hover:text-text-primary"
                    >
                      <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                        {showPassword ? 'visibility_off' : 'visibility'}
                      </span>
                    </button>
                  </div>
                </div>

                <PasswordStrengthMeter strength={strength} />

                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="auth-modal-signup-confirm"
                    className="font-mono text-[11px] text-text-secondary"
                  >
                    Confirm Password
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id="auth-modal-signup-confirm"
                      type={showConfirmPassword ? 'text' : 'password'}
                      required
                      minLength={8}
                      maxLength={128}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter password"
                      className="w-full pl-3 pr-10 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword((prev) => !prev)}
                      aria-label={
                        showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                      }
                      className="absolute right-2 p-1 text-text-muted hover:text-text-primary"
                    >
                      <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                        {showConfirmPassword ? 'visibility_off' : 'visibility'}
                      </span>
                    </button>
                  </div>
                </div>

                <label className="flex items-start gap-2 text-[11px] text-text-secondary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={acceptedTerms}
                    onChange={(e) => setAcceptedTerms(e.target.checked)}
                    className="mt-0.5 accent-primary"
                  />
                  <span>
                    I agree to the terms of use and privacy policy, and understand new accounts
                    never receive automatic Admin privileges.
                  </span>
                </label>

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => switchView('login')}
                    className="px-3 py-1.5 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary text-[12px]"
                  >
                    Back to Sign In
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-lg bg-primary text-on-primary font-semibold text-[12px] hover:bg-secondary transition-colors"
                  >
                    Check Details
                  </button>
                </div>
              </form>
            )}

            {/* FORGOT PASSWORD (Honest Backend Limitation) */}
            {!isBootstrap && view === 'forgot' && (
              <form onSubmit={handleForgotPasswordSubmit} className="flex flex-col gap-3" noValidate>
                <div className="p-2.5 rounded-lg bg-surface-container-low border border-border-subtle text-[11px] text-text-secondary leading-relaxed">
                  <strong className="text-text-primary">Automated recovery unavailable:</strong>{' '}
                  This backend does not yet provide expiring, single-use password-reset tokens or
                  outbound email delivery.
                </div>

                <label className="flex flex-col gap-1">
                  <span className="font-mono text-[11px] text-text-secondary">
                    Username or Email Address
                  </span>
                  <input
                    type="text"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="e.g., m.patel or analyst@company.com"
                    className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[12px] border border-border-subtle focus:outline-none focus:border-primary"
                  />
                </label>

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => switchView('login')}
                    className="px-3 py-1.5 rounded-lg bg-surface-container text-text-secondary hover:text-text-primary text-[12px]"
                  >
                    Back to Sign In
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-lg bg-primary text-on-primary font-semibold text-[12px] hover:bg-secondary transition-colors"
                  >
                    View Recovery Status
                  </button>
                </div>
              </form>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

interface PasswordStrengthMeterProps {
  strength: ReturnType<typeof evaluatePasswordStrength>;
}

export const PasswordStrengthMeter: React.FC<PasswordStrengthMeterProps> = ({ strength }) => (
  <div className="flex flex-col gap-1.5 p-2.5 rounded-lg bg-surface-container-low border border-border-subtle/70">
    <div className="flex items-center justify-between text-[11px]">
      <span className="text-text-muted">Password strength</span>
      <span className={`font-semibold ${strength.textColorClass}`}>{strength.label}</span>
    </div>
    <div className="h-1.5 w-full rounded-full bg-surface-container overflow-hidden">
      <div
        className={`h-full rounded-full transition-all duration-200 ${strength.barWidthClass} ${strength.barColorClass}`}
      />
    </div>
    <ul className="grid grid-cols-1 gap-0.5 text-[11px] mt-0.5">
      {strength.checks.map((c) => (
        <li
          key={c.id}
          className={`flex items-center gap-1.5 ${
            c.met ? 'text-status-operational' : 'text-text-muted'
          }`}
        >
          <span className="material-symbols-outlined text-[13px]" aria-hidden="true">
            {c.met ? 'check_circle' : 'radio_button_unchecked'}
          </span>
          <span>{c.label}</span>
        </li>
      ))}
    </ul>
  </div>
);
