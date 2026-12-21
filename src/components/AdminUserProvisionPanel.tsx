import React, { useMemo, useState } from 'react';
import { AuthUser, UserRole } from '../types/soc';
import {
  evaluatePasswordStrength,
  ROLE_CATALOG,
  validateUsername,
} from '../utils/authHelpers';
import { PasswordStrengthMeter } from './AuthModal';

export interface CreateUserOutcome {
  ok: boolean;
  user?: AuthUser;
  error?: string;
}

interface AdminUserProvisionPanelProps {
  onCreateUser: (payload: {
    username: string;
    password: string;
    role: UserRole;
    display_name: string;
  }) => Promise<CreateUserOutcome>;
}

/**
 * Admin-only individual account provisioning panel backed by the existing
 * FastAPI endpoint POST /api/auth/users (backend/app/auth.py).
 * Defaults to least-privilege `viewer` role.
 */
export const AdminUserProvisionPanel: React.FC<AdminUserProvisionPanelProps> = ({
  onCreateUser,
}) => {
  const [displayName, setDisplayName] = useState('');
  const [username, setUsername] = useState('');
  const [role, setRole] = useState<UserRole>('viewer');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdUser, setCreatedUser] = useState<AuthUser | null>(null);

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setCreatedUser(null);

    if (displayName.trim().length < 2) {
      setError('Full name must be at least 2 characters.');
      return;
    }
    const userErr = validateUsername(username, 'create');
    if (userErr) {
      setError(userErr);
      return;
    }
    if (!strength.meetsBackendMinimum) {
      setError('Temporary password must be at least 8 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const outcome = await onCreateUser({
        username: username.trim().toLowerCase(),
        password,
        role,
        display_name: displayName.trim(),
      });
      if (!outcome.ok || !outcome.user) {
        setError(outcome.error ?? 'Failed to create user account.');
        return;
      }
      setCreatedUser(outcome.user);
      setDisplayName('');
      setUsername('');
      setRole('viewer');
      setPassword('');
      setConfirmPassword('');
      setShowPassword(false);
      setShowConfirmPassword(false);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section
      aria-label="Admin Account Provisioning"
      className="rounded-xl bg-surface-card border border-border-subtle/70 p-5 flex flex-col gap-4"
    >
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-[16px] font-semibold text-text-primary">
            Admin account provisioning
          </h2>
          <span className="px-2 py-0.5 rounded bg-primary/15 text-primary font-mono text-[10px] font-semibold uppercase">
            Admin only · POST /api/auth/users
          </span>
        </div>
        <p className="text-[13px] text-text-secondary mt-1">
          Create unique individual accounts with role-based permissions. New accounts default to{' '}
          <strong className="text-text-primary">Viewer</strong> (least privilege). Share initial
          credentials through a secure channel; email delivery is not configured on this backend.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="p-3 rounded-lg bg-severity-critical/10 border border-severity-critical/30 text-[12px] text-severity-critical"
        >
          {error}
        </div>
      )}

      {createdUser && (
        <div
          role="status"
          className="p-3 rounded-lg bg-status-operational/10 border border-status-operational/30 text-[12px] text-text-primary flex flex-col gap-0.5"
        >
          <span className="font-semibold text-status-operational">
            Account created on server
          </span>
          <span>
            {createdUser.display_name} (<span className="font-mono">@{createdUser.username}</span>)
            assigned role <strong className="uppercase">{createdUser.role}</strong> · ID{' '}
            <span className="font-mono">{createdUser.user_id}</span>.
          </span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="grid grid-cols-1 md:grid-cols-2 gap-3.5" noValidate>
        <label className="flex flex-col gap-1">
          <span className="font-mono text-[11px] text-text-secondary">Full Name</span>
          <input
            type="text"
            required
            minLength={2}
            maxLength={100}
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="e.g., Maya Patel"
            className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[13px] border border-border-subtle focus:outline-none focus:border-primary"
          />
        </label>

        <label className="flex flex-col gap-1">
          <span className="font-mono text-[11px] text-text-secondary">
            Unique Username (3-64 chars)
          </span>
          <input
            type="text"
            required
            minLength={3}
            maxLength={64}
            autoComplete="off"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="e.g., m.patel"
            className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[13px] border border-border-subtle focus:outline-none focus:border-primary"
          />
        </label>

        <label className="flex flex-col gap-1">
          <span className="font-mono text-[11px] text-text-secondary">Assigned Role</span>
          <select
            aria-label="Assigned role"
            value={role}
            onChange={(e) => setRole(e.target.value as UserRole)}
            className="px-3 py-2 rounded-lg bg-surface-container-low text-text-primary text-[13px] border border-border-subtle focus:outline-none focus:border-primary"
          >
            {ROLE_CATALOG.map((r) => (
              <option key={r.role} value={r.role}>
                {r.title} ({r.role})
              </option>
            ))}
          </select>
        </label>

        <div className="flex items-end">
          <p className="text-[11px] text-text-muted leading-snug pb-1">
            {ROLE_CATALOG.find((r) => r.role === role)?.summary}
          </p>
        </div>

        <div className="flex flex-col gap-1">
          <label
            htmlFor="admin-provision-password"
            className="font-mono text-[11px] text-text-secondary"
          >
            Initial Password (min 8 chars)
          </label>
          <div className="relative flex items-center">
            <input
              id="admin-provision-password"
              type={showPassword ? 'text' : 'password'}
              required
              minLength={8}
              maxLength={128}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter strong password"
              className="w-full pl-3 pr-10 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[13px] border border-border-subtle focus:outline-none focus:border-primary"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              aria-label={showPassword ? 'Hide initial password' : 'Show initial password'}
              className="absolute right-2 p-1 text-text-muted hover:text-text-primary"
            >
              <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                {showPassword ? 'visibility_off' : 'visibility'}
              </span>
            </button>
          </div>
        </div>

        <div className="flex flex-col gap-1">
          <label
            htmlFor="admin-provision-confirm"
            className="font-mono text-[11px] text-text-secondary"
          >
            Confirm Initial Password
          </label>
          <div className="relative flex items-center">
            <input
              id="admin-provision-confirm"
              type={showConfirmPassword ? 'text' : 'password'}
              required
              minLength={8}
              maxLength={128}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Re-enter password"
              className="w-full pl-3 pr-10 py-2 rounded-lg bg-surface-container-low text-text-primary font-mono text-[13px] border border-border-subtle focus:outline-none focus:border-primary"
            />
            <button
              type="button"
              onClick={() => setShowConfirmPassword((prev) => !prev)}
              aria-label={
                showConfirmPassword ? 'Hide confirm initial password' : 'Show confirm initial password'
              }
              className="absolute right-2 p-1 text-text-muted hover:text-text-primary"
            >
              <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                {showConfirmPassword ? 'visibility_off' : 'visibility'}
              </span>
            </button>
          </div>
        </div>

        <div className="md:col-span-2">
          <PasswordStrengthMeter strength={strength} />
        </div>

        <div className="md:col-span-2 flex justify-end">
          <button
            type="submit"
            disabled={submitting}
            className="px-4 py-2 min-h-[38px] rounded-lg bg-primary text-on-primary text-[13px] font-semibold hover:bg-secondary transition-colors disabled:opacity-60"
          >
            {submitting ? 'Creating account...' : 'Create User Account'}
          </button>
        </div>
      </form>
    </section>
  );
};
