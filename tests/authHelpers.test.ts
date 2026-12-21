import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  buildBackendAuthCapabilities,
  evaluatePasswordStrength,
  formatAuthErrorMessage,
  parseTokenExpiryDisplay,
  validateEmailFormat,
  validateUsername,
} from '../src/utils/authHelpers.ts';
import { computeRbacPermissions } from '../src/utils/socAnalytics.ts';
import {
  bootstrapAdmin,
  clearAuthSession,
  createUserApi,
  loginUser,
  setAuthSession,
  setRuntimeApiBaseUrl,
} from '../src/services/trailguardApi.ts';

function makeToken(expSeconds: number): string {
  const payload = Buffer.from(JSON.stringify({ sub: 'USR-1', exp: expSeconds }), 'utf-8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  return `${payload}.mocksig`;
}

function startJsonServer(
  handler: (req: http.IncomingMessage, body: string) => { status: number; body: unknown }
): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const result = handler(req, body);
        res.writeHead(result.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(result.body));
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as { port: number };
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test('validateUsername enforces login min 1 char and create 3-64 safe chars', () => {
  assert.equal(validateUsername('', 'login'), 'Username is required.');
  assert.equal(validateUsername('a', 'login'), null);
  assert.equal(validateUsername('ab', 'login'), null);
  assert.equal(validateUsername('ab', 'create'), 'Username must be at least 3 characters.');
  assert.equal(validateUsername('bad user!', 'create'), 'Use only letters, numbers, dots, underscores, or hyphens.');
  assert.equal(validateUsername('m.patel_01', 'create'), null);
});

test('validateEmailFormat validates email syntax strictly', () => {
  assert.notEqual(validateEmailFormat(''), null);
  assert.notEqual(validateEmailFormat('not-an-email'), null);
  assert.notEqual(validateEmailFormat('a@b'), null);
  assert.equal(validateEmailFormat('analyst@trailguard.example'), null);
});

test('evaluatePasswordStrength scores passwords and enforces 8-char backend minimum', () => {
  assert.equal(evaluatePasswordStrength('').meetsBackendMinimum, false);
  assert.equal(evaluatePasswordStrength('short1!').meetsBackendMinimum, false);
  assert.equal(evaluatePasswordStrength('Abcdefgh').meetsBackendMinimum, true);
  const strong = evaluatePasswordStrength('TrailGuard!2026');
  assert.equal(strong.meetsBackendMinimum, true);
  assert.ok(strong.score >= 3);
  assert.equal(strong.checks.every((c) => c.met), true);
});

test('parseTokenExpiryDisplay detects valid, expiring soon, and expired tokens', () => {
  const now = 1_700_000_000_000;
  const expired = parseTokenExpiryDisplay(makeToken(Math.floor(now / 1000) - 60), now);
  assert.equal(expired.isExpired, true);
  assert.equal(expired.formattedRemaining, 'Expired');

  const soon = parseTokenExpiryDisplay(makeToken(Math.floor(now / 1000) + 300), now);
  assert.equal(soon.isExpired, false);
  assert.equal(soon.isExpiringSoon, true);

  const valid = parseTokenExpiryDisplay(makeToken(Math.floor(now / 1000) + 7200), now);
  assert.equal(valid.isExpired, false);
  assert.equal(valid.isExpiringSoon, false);
  assert.match(valid.formattedRemaining, /2h/);
});

test('formatAuthErrorMessage returns generic safe messages for auth HTTP codes', () => {
  assert.equal(
    formatAuthErrorMessage(401, 'invalid_credentials: User not found', 'login'),
    'Invalid username or password.'
  );
  assert.match(formatAuthErrorMessage(429, 'rate_limited', 'login'), /Too many attempts/i);
  assert.match(formatAuthErrorMessage(409, 'duplicate_user', 'create-user'), /already registered/i);
  assert.match(formatAuthErrorMessage(403, 'forbidden', 'create-user'), /Administrator privileges/i);
});

test('buildBackendAuthCapabilities honestly reports active vs missing backend capabilities', () => {
  const caps = buildBackendAuthCapabilities(
    {
      has_users: true,
      user_count: 1,
      bootstrap_required: false,
      persistent_secret: false,
      read_auth_required: true,
      ingest_token_required: true,
    },
    true
  );
  assert.equal(caps.find((c) => c.id === 'login-rbac')?.supported, true);
  assert.equal(caps.find((c) => c.id === 'admin-provision')?.supported, true);
  assert.equal(caps.find((c) => c.id === 'persistent-secret')?.supported, false);
  assert.equal(caps.find((c) => c.id === 'public-signup')?.supported, false);
  assert.equal(caps.find((c) => c.id === 'email-verify')?.supported, false);
  assert.equal(caps.find((c) => c.id === 'password-recovery')?.supported, false);
  assert.equal(caps.find((c) => c.id === 'mfa-revocation')?.supported, false);
});

test('computeRbacPermissions keeps viewer strictly read-only', () => {
  const perms = computeRbacPermissions({
    session: {
      token: 'tok',
      user: { user_id: 'USR-V1', username: 'viewer1', role: 'viewer', display_name: 'Viewer User' },
    },
    authSupported: true,
    backendConnected: true,
  });
  assert.equal(perms.isAuthenticated, true);
  assert.equal(perms.canAnalystMutate, false);
  assert.equal(perms.canReadAudit, false);
  assert.equal(perms.canReadSoar, false);
  assert.equal(perms.canAdminMutate, false);
});

test('loginUser & bootstrapAdmin parse nested FastAPI AuthError, 422 arrays, and reject missing access_token', async () => {
  const srv = await startJsonServer((req, body) => {
    if (req.url === '/api/auth/login') {
      const parsed = JSON.parse(body) as { username: string; password: string };
      if (parsed.username === 'bad') {
        return {
          status: 401,
          body: {
            detail: {
              status: 'error',
              error: { code: 'invalid_credentials', message: 'Invalid username or password.' },
            },
          },
        };
      }
      if (parsed.username === 'short') {
        return {
          status: 422,
          body: {
            detail: [{ loc: ['body', 'password'], msg: 'Field required', type: 'missing' }],
          },
        };
      }
      if (parsed.username === 'malformed') {
        return {
          status: 200,
          body: { token: 'wrong-field-name', user: { user_id: 'U1', username: 'x', role: 'admin', display_name: 'X' } },
        };
      }
    }
    if (req.url === '/api/auth/bootstrap') {
      return {
        status: 403,
        body: {
          detail: {
            status: 'error',
            error: { code: 'bootstrap_disabled', message: 'Public admin bootstrap is disabled.' },
          },
        },
      };
    }
    return { status: 404, body: { detail: 'Not found' } };
  });

  try {
    clearAuthSession();
    setRuntimeApiBaseUrl(srv.url);

    const badLogin = await loginUser({ username: 'bad', password: 'wrong' });
    assert.equal(badLogin.statusCode, 401);
    assert.match(badLogin.error ?? '', /invalid_credentials: Invalid username or password/);

    const valErr = await loginUser({ username: 'short', password: '' });
    assert.equal(valErr.statusCode, 422);
    assert.match(valErr.error ?? '', /password: Field required/);

    const malformed = await loginUser({ username: 'malformed', password: 'ok' });
    assert.equal(malformed.data, null);
    assert.match(malformed.error ?? '', /access_token/);

    const boot = await bootstrapAdmin({
      username: 'admin',
      password: 'Password!123',
      display_name: 'Admin',
    });
    assert.equal(boot.statusCode, 403);
    assert.match(boot.error ?? '', /bootstrap_disabled/);
  } finally {
    clearAuthSession();
    setRuntimeApiBaseUrl('');
    await srv.close();
  }
});

test('createUserApi calls POST /api/auth/users with exact contract and handles 201, 409, and 403', async () => {
  let lastAuthHeader = '';
  let lastPayload: Record<string, unknown> = {};
  const srv = await startJsonServer((req, body) => {
    lastAuthHeader = String(req.headers.authorization ?? '');
    if (req.url === '/api/auth/users' && req.method === 'POST') {
      lastPayload = JSON.parse(body) as Record<string, unknown>;
      if (lastAuthHeader !== 'Bearer admin-tok') {
        return {
          status: 403,
          body: {
            detail: { status: 'error', error: { code: 'forbidden', message: 'Administrator privileges required.' } },
          },
        };
      }
      if (lastPayload.username === 'existing') {
        return {
          status: 409,
          body: {
            detail: { status: 'error', error: { code: 'duplicate_user', message: 'Username already exists.' } },
          },
        };
      }
      return {
        status: 201,
        body: {
          user_id: 'USR-NEW1',
          username: lastPayload.username,
          role: lastPayload.role,
          display_name: lastPayload.display_name,
          created_at: new Date().toISOString(),
        },
      };
    }
    return { status: 404, body: { detail: 'Not found' } };
  });

  try {
    setRuntimeApiBaseUrl(srv.url);
    setAuthSession({
      token: 'admin-tok',
      user: { user_id: 'USR-A1', username: 'admin', role: 'admin', display_name: 'Admin' },
    });

    const created = await createUserApi({
      username: 'm.patel',
      password: 'Password!123',
      role: 'viewer',
      display_name: 'Maya Patel',
    });
    assert.equal(created.statusCode, 201);
    assert.equal(created.data?.role, 'viewer');
    assert.equal(lastAuthHeader, 'Bearer admin-tok');
    assert.deepEqual(Object.keys(lastPayload).sort(), ['display_name', 'password', 'role', 'username']);

    const dup = await createUserApi({
      username: 'existing',
      password: 'Password!123',
      role: 'analyst',
      display_name: 'Existing User',
    });
    assert.equal(dup.statusCode, 409);
    assert.match(dup.error ?? '', /duplicate_user/);

    setAuthSession({
      token: 'analyst-tok',
      user: { user_id: 'USR-N1', username: 'analyst', role: 'analyst', display_name: 'Analyst' },
    });
    const forbidden = await createUserApi({
      username: 'other',
      password: 'Password!123',
      role: 'viewer',
      display_name: 'Other User',
    });
    assert.equal(forbidden.statusCode, 403);
    assert.match(forbidden.error ?? '', /forbidden/);
  } finally {
    clearAuthSession();
    setRuntimeApiBaseUrl('');
    await srv.close();
  }
});
