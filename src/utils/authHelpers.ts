import { AuthStatus, UserRole } from '../types/soc';

export type PasswordStrengthLevel = 'empty' | 'very-weak' | 'weak' | 'fair' | 'strong' | 'very-strong';

export interface PasswordStrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  level: PasswordStrengthLevel;
  label: string;
  barWidthClass: string;
  barColorClass: string;
  textColorClass: string;
  checks: Array<{
    id: string;
    label: string;
    met: boolean;
  }>;
  meetsBackendMinimum: boolean;
}

export interface TokenExpiryInfo {
  expiresAtMs: number | null;
  remainingSeconds: number | null;
  isExpired: boolean;
  isExpiringSoon: boolean;
  formattedRemaining: string;
}

export interface AuthCapabilityItem {
  id: string;
  label: string;
  supported: boolean;
  statusLabel: string;
  detail: string;
}

export const ROLE_CATALOG: Array<{
  role: UserRole;
  title: string;
  summary: string;
}> = [
  {
    role: 'viewer',
    title: 'Viewer',
    summary: 'Read-only access to permitted dashboards, alerts, and incident views. Default least-privilege role.',
  },
  {
    role: 'analyst',
    title: 'Analyst',
    summary: 'Investigates alerts, manages incidents and notes, views Audit Trail and Response Queue, and runs benchmarks.',
  },
  {
    role: 'admin',
    title: 'Admin',
    summary: 'Manages individual accounts (POST /api/auth/users), approves/rejects/rolls back SOAR actions, and retrains ML models.',
  },
];

export const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
export const USERNAME_CREATE_REGEX = /^[a-zA-Z0-9._-]+$/;

export function validateEmailFormat(email: string): string | null {
  const trimmed = email.trim();
  if (!trimmed) return 'Email address is required.';
  if (trimmed.length > 254 || !EMAIL_REGEX.test(trimmed)) {
    return 'Enter a valid email address (e.g., analyst@company.com).';
  }
  return null;
}

export function validateUsername(username: string, mode: 'login' | 'create'): string | null {
  const trimmed = username.trim();
  if (!trimmed) {
    return 'Username is required.';
  }
  if (trimmed.length > 64) {
    return 'Username must be 64 characters or fewer.';
  }
  if (mode === 'create') {
    if (trimmed.length < 3) {
      return 'Username must be at least 3 characters.';
    }
    if (!USERNAME_CREATE_REGEX.test(trimmed)) {
      return 'Use only letters, numbers, dots, underscores, or hyphens.';
    }
  }
  return null;
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  const checks = [
    { id: 'length8', label: 'At least 8 characters (backend minimum)', met: password.length >= 8 },
    { id: 'length12', label: '12+ characters recommended for SOC accounts', met: password.length >= 12 },
    { id: 'mixedCase', label: 'Uppercase and lowercase letters', met: /[a-z]/.test(password) && /[A-Z]/.test(password) },
    { id: 'number', label: 'At least one number', met: /\d/.test(password) },
    { id: 'symbol', label: 'At least one symbol (!@#$%^&*)', met: /[^a-zA-Z0-9]/.test(password) },
  ];

  if (!password) {
    return {
      score: 0,
      level: 'empty',
      label: 'Enter a password',
      barWidthClass: 'w-0',
      barColorClass: 'bg-border-subtle',
      textColorClass: 'text-text-muted',
      checks,
      meetsBackendMinimum: false,
    };
  }

  let points = 0;
  if (password.length >= 8) points += 1;
  if (password.length >= 12) points += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) points += 1;
  if (/\d/.test(password) && /[^a-zA-Z0-9]/.test(password)) points += 1;
  else if (/\d/.test(password) || /[^a-zA-Z0-9]/.test(password)) points += 0.5;

  const rounded = Math.min(4, Math.max(0, Math.floor(points))) as 0 | 1 | 2 | 3 | 4;

  if (password.length < 8) {
    return {
      score: 0,
      level: 'very-weak',
      label: 'Too short (min 8 chars)',
      barWidthClass: 'w-1/5',
      barColorClass: 'bg-severity-critical',
      textColorClass: 'text-severity-critical',
      checks,
      meetsBackendMinimum: false,
    };
  }

  if (rounded <= 1) {
    return {
      score: 1,
      level: 'weak',
      label: 'Weak',
      barWidthClass: 'w-2/5',
      barColorClass: 'bg-severity-high',
      textColorClass: 'text-severity-high',
      checks,
      meetsBackendMinimum: true,
    };
  }

  if (rounded === 2) {
    return {
      score: 2,
      level: 'fair',
      label: 'Fair',
      barWidthClass: 'w-3/5',
      barColorClass: 'bg-severity-medium',
      textColorClass: 'text-severity-medium',
      checks,
      meetsBackendMinimum: true,
    };
  }

  if (rounded === 3) {
    return {
      score: 3,
      level: 'strong',
      label: 'Strong',
      barWidthClass: 'w-4/5',
      barColorClass: 'bg-primary',
      textColorClass: 'text-primary',
      checks,
      meetsBackendMinimum: true,
    };
  }

  return {
    score: 4,
    level: 'very-strong',
    label: 'Very strong',
    barWidthClass: 'w-full',
    barColorClass: 'bg-status-operational',
    textColorClass: 'text-status-operational',
    checks,
    meetsBackendMinimum: true,
  };
}

function decodeBase64Url(input: string): string | null {
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (-normalized.length) % 4;
    const padded = normalized + '='.repeat(padLen < 0 ? padLen + 4 : padLen);
    if (typeof atob === 'function') {
      return atob(padded);
    }
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(padded, 'base64').toString('utf-8');
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Decodes the backend-issued token's `exp` claim strictly for read-only UI display
 * (remaining time indicator and stale-session cleanup). Authorization is NEVER
 * determined from this value — the FastAPI server verifies every Bearer signature.
 */
export function parseTokenExpiryDisplay(token: string | null | undefined, nowMs = Date.now()): TokenExpiryInfo {
  const empty: TokenExpiryInfo = {
    expiresAtMs: null,
    remainingSeconds: null,
    isExpired: false,
    isExpiringSoon: false,
    formattedRemaining: 'Session expiry unavailable',
  };
  if (!token) return empty;
  const parts = token.split('.');
  // TrailGuard backend uses `<b64payload>.<b64sig>` (2 parts); standard JWT uses 3 parts.
  const payloadPart = parts.length === 3 ? parts[1] : parts.length === 2 ? parts[0] : null;
  if (!payloadPart) return empty;

  const decoded = decodeBase64Url(payloadPart);
  if (!decoded) return empty;

  try {
    const payload = JSON.parse(decoded) as { exp?: unknown };
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= 0) {
      return empty;
    }
    const expiresAtMs = payload.exp * 1000;
    const remainingSeconds = Math.floor((expiresAtMs - nowMs) / 1000);
    if (remainingSeconds <= 0) {
      return {
        expiresAtMs,
        remainingSeconds: 0,
        isExpired: true,
        isExpiringSoon: true,
        formattedRemaining: 'Expired',
      };
    }
    const hours = Math.floor(remainingSeconds / 3600);
    const minutes = Math.floor((remainingSeconds % 3600) / 60);
    const formattedRemaining =
      hours > 0 ? `${hours}h ${minutes}m remaining` : `${Math.max(1, minutes)}m remaining`;
    return {
      expiresAtMs,
      remainingSeconds,
      isExpired: false,
      isExpiringSoon: remainingSeconds <= 15 * 60,
      formattedRemaining,
    };
  } catch {
    return empty;
  }
}

export function formatAuthErrorMessage(
  statusCode: number | undefined,
  rawError: string | undefined,
  context: 'login' | 'bootstrap' | 'create-user'
): string {
  const err = rawError ?? '';
  if (statusCode === 429 || /rate_limited/i.test(err)) {
    return 'Too many attempts. Please wait a minute and try again.';
  }
  if (statusCode === 401 || /invalid_credentials/i.test(err)) {
    return context === 'login'
      ? 'Invalid username or password.'
      : 'Your session is missing or expired. Please sign in again.';
  }
  if (statusCode === 403 || /bootstrap_disabled|forbidden/i.test(err)) {
    if (context === 'bootstrap') {
      return 'Public admin setup is disabled on this server. Ask the server operator to configure the initial admin account.';
    }
    if (context === 'create-user') {
      return 'Administrator privileges are required to create user accounts.';
    }
    return 'You do not have permission to perform this action.';
  }
  if (statusCode === 409 || /duplicate_user|already_bootstrapped/i.test(err)) {
    if (context === 'bootstrap') {
      return 'An administrator account already exists. Please use Sign In instead.';
    }
    return 'That username is already registered. Choose a unique username.';
  }
  if (statusCode === 404 || statusCode === 405) {
    return 'This authentication endpoint is not available on the connected backend.';
  }
  if (statusCode === 503 || statusCode === 502 || statusCode === 504) {
    return 'The authentication service is temporarily unavailable. Please try again shortly.';
  }
  if (statusCode === 422) {
    return err || 'One or more fields did not pass server validation. Check your input and try again.';
  }
  if (/NO_API_BASE_URL|not configured/i.test(err)) {
    return 'Backend URL is not configured. Open Settings to connect your TrailGuard FastAPI server.';
  }
  if (/timed out/i.test(err)) {
    return 'The backend took too long to respond (possible cold start). Please retry.';
  }
  return err || 'Unable to complete the request. Check your backend connection and try again.';
}

export function buildBackendAuthCapabilities(
  authStatus: AuthStatus | null,
  authSupported: boolean
): AuthCapabilityItem[] {
  return [
    {
      id: 'login-rbac',
      label: 'Individual Sign-In & RBAC (Admin / Analyst / Viewer)',
      supported: authSupported,
      statusLabel: authSupported ? 'Active on backend' : 'Unavailable',
      detail: 'POST /api/auth/login and GET /api/auth/me with Bearer tokens and role checks.',
    },
    {
      id: 'admin-provision',
      label: 'Admin-Provisioned Individual Accounts',
      supported: authSupported,
      statusLabel: authSupported ? 'Active on backend' : 'Unavailable',
      detail: 'POST /api/auth/users lets signed-in Admins create unique Viewer, Analyst, or Admin accounts.',
    },
    {
      id: 'hashing-rate-audit',
      label: 'Salted scrypt Hashing, Per-IP Rate Limit & Audit Log',
      supported: authSupported,
      statusLabel: authSupported ? 'Active on backend' : 'Unavailable',
      detail: 'Salted scrypt hashes (n=16384), 30 req/min/IP sliding-window limit, and hash-chained sign-in logs. Argon2id & account lockout are not configured.',
    },
    {
      id: 'persistent-secret',
      label: 'Persistent Server Signing Secret (AUTH_SECRET)',
      supported: Boolean(authStatus?.persistent_secret),
      statusLabel: authStatus
        ? authStatus.persistent_secret
          ? 'Configured'
          : 'Ephemeral (dev mode)'
        : 'Unknown',
      detail: 'When ephemeral, server restarts invalidate issued tokens.',
    },
    {
      id: 'public-signup',
      label: 'Public Self-Service Sign Up & Email Field',
      supported: false,
      statusLabel: 'Backend endpoint missing',
      detail: 'No POST /api/auth/register endpoint or email column exists in backend/app/database.py.',
    },
    {
      id: 'pending-approval',
      label: 'Pending Approval Queue & User List / Deactivation',
      supported: false,
      statusLabel: 'Backend endpoint missing',
      detail: 'No pending-approval status, GET /api/auth/users, or user approval endpoints exist yet.',
    },
    {
      id: 'email-verify',
      label: 'Email Verification',
      supported: false,
      statusLabel: 'Backend endpoint missing',
      detail: 'No email verification token storage or outbound email service is configured.',
    },
    {
      id: 'password-recovery',
      label: 'Forgot / Reset Password & Self-Service Password Change',
      supported: false,
      statusLabel: 'Backend endpoint missing',
      detail: 'No single-use reset token or change-password endpoints exist yet.',
    },
    {
      id: 'mfa-revocation',
      label: 'Multi-Factor Authentication (MFA) & Server Session Revocation',
      supported: false,
      statusLabel: 'Backend endpoint missing',
      detail: 'No TOTP/WebAuthn MFA or server-side logout/token-revocation blocklist exists yet.',
    },
  ];
}
