'use strict';

/**
 * Rate limit test.
 *
 * The limits are enforced per IP. A dedicated server instance with a low
 * limit is started so that the test does not depend on the shared instance
 * used by the other suites.
 */

const test = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');

const PORT = Number(process.env.RATELIMIT_TEST_PORT || 3194);
const BASE = 'http://127.0.0.1:' + PORT;
const DATABASE_URL =
  process.env.DATABASE_URL ||
  'postgresql://postgres:password@localhost:55432/phishshield_test';

let server;

test.before(async () => {
  server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {
      ...process.env,
      PORT: String(PORT),
      DATABASE_URL,
      ADMIN_EMAIL: 'ratelimit-admin@test.local',
      ADMIN_PASSWORD: 'RateLimitAdminPass123',
      JWT_SECRET: 'rate-limit-test-secret-012345',
      NODE_ENV: 'test',
      COOKIE_SECURE: 'false',
      AUTH_RATE_LIMIT_MAX: '5',
      RATE_LIMIT_MAX: '1000'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  server.stdout.resume();
  server.stderr.resume();

  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(BASE + '/health');
      if (res.status) return;
    } catch {}
    await new Promise(r => setTimeout(r, 250));
  }
  throw new Error('server did not start');
});

test.after(() => {
  if (server) server.kill();
});

test('repeated sign-in attempts are rate limited', async () => {
  const statuses = [];

  for (let i = 0; i < 12; i++) {
    const res = await fetch(BASE + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'ratelimit-admin@test.local', password: 'wrong-password' })
    });
    statuses.push(res.status);
  }

  assert.ok(
    statuses.includes(429),
    'the login route must answer with 429 once the limit is reached: ' + statuses.join(',')
  );

  const firstLimit = statuses.indexOf(429);
  assert.ok(firstLimit >= 5, 'the limit must allow the first five attempts: ' + statuses.join(','));
});
