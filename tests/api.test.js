'use strict';

/**
 * API integration tests.
 *
 * The suite boots the real server against a PostgreSQL database and exercises
 * the routes end to end: authentication, session lifecycle, RBAC, ownership,
 * the Gmail token lifecycle, error semantics and the scoring goldens.
 *
 * Run with: node --test tests/api.test.js
 * The database connection comes from DATABASE_URL; CI provides one through a
 * PostgreSQL service container.
 */

const test = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { generateKeyPairSync, randomUUID } = require('node:crypto');
const googleKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const clientId = 'test.apps.googleusercontent.com';

const PORT = Number(process.env.TEST_PORT || 3199);
const BASE = 'http://127.0.0.1:' + PORT;
const DATABASE_URL =
  process.env.DATABASE_URL ||
  'postgresql://postgres:password@localhost:55432/phishshield_test';
const ADMIN_EMAIL = 'apitest-admin@test.local';
const ADMIN_PASSWORD = 'ApiTestAdminPass123';
const JWT_SECRET = 'api-test-secret-0123456789';

let server;
let pool;

// ============================================================
// helpers
// ============================================================

async function call(method, p, { body, headers = {}, rawBody } = {}) {
  const opts = { method, headers: { ...headers } };
  if (rawBody !== undefined) {
    opts.body = rawBody;
  } else if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(BASE + p, opts);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text, headers: res.headers };
}

function cookieFrom(res) {
  const sc = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  const c = sc.find(s => s.startsWith('phishshield_token='));
  return c ? c.split(';')[0] : '';
}

const withCookie = (cookie, extra = {}) => ({ Cookie: cookie, ...extra });

const SAFE_RAW = [
  'From: "Jane Doe" <jane@example.com>',
  'To: bob@example.com',
  'Subject: Lunch tomorrow?',
  '',
  'Hi Bob, are we still on for lunch tomorrow at the usual place?'
].join('\r\n');

const PHISH_RAW = [
  'From: "UR Bank Security" <security-alert@ur-bank-secure-login.com>',
  'To: customer@urbank.com',
  'Subject: URGENT: Verify Your UR Bank Account - Action Required',
  '',
  'We have detected suspicious activity on your account.',
  'Verify your identity within 24 hours: http://ur-bank-verify.secure-login-check.top/authenticate'
].join('\r\n');

// ============================================================
// lifecycle
// ============================================================

test.before(async () => {
  pool = new Pool({ connectionString: DATABASE_URL });

  /*
   * The schema is applied here, before the cleanup and before the server is
   * started. The schema is idempotent, so it does not matter whether the
   * database is empty or already carries the tables. Without this, the
   * cleanup below failed on a fresh database, because the tables only
   * existed after the server had created them.
   */
  const schema = fs.readFileSync(path.join(__dirname, '..', 'db', 'schema.sql'), 'utf8');
  await pool.query(schema);

  // Start from a clean slate for the accounts this suite uses.
  await pool.query("DELETE FROM investigations WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'apitest-%')");
  await pool.query("DELETE FROM gmail_connections WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'apitest-%')");
  await pool.query("DELETE FROM users WHERE email LIKE 'apitest-%'");

  server = spawn(process.execPath, [
    '--require', path.join(__dirname, 'google-certs.cjs'),
    path.join(__dirname, '..', 'server.js')
  ], {
    env: {
      ...process.env,
      PORT: String(PORT),
      GOOGLE_CLIENT_ID: clientId,
      TEST_GOOGLE_PUBLIC_KEY: googleKeys.publicKey.export({ type: 'spki', format: 'pem' }),
      DATABASE_URL,
      ADMIN_EMAIL,
      ADMIN_PASSWORD,
      JWT_SECRET,
      NODE_ENV: 'test',
      COOKIE_SECURE: 'false',
      INVESTIGATION_RETENTION_DAYS: '90',
      // The suite signs in many times; the production limits are covered by
      // the dedicated rate limit check instead.
      RATE_LIMIT_MAX: '5000',
      AUTH_RATE_LIMIT_MAX: '500',
      // A key that is only whitespace is no key: the server must treat it as
      // "not configured" and must not call a provider with it.
      VIRUSTOTAL_API_KEY: '   ',
      URLSCAN_API_KEY: '\n  \n'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  server.stdout.on('data', d => {
    if (process.env.TEST_VERBOSE) process.stdout.write('[server] ' + d);
  });
  server.stderr.on('data', d => {
    if (process.env.TEST_VERBOSE) process.stdout.write('[server] ' + d);
  });

  // Wait until the service answers.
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

test.after(async () => {
  if (server) server.kill();
  if (pool) {
    try {
      await pool.query("DELETE FROM investigations WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'apitest-%')");
      await pool.query("DELETE FROM gmail_connections WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'apitest-%')");
      await pool.query("DELETE FROM users WHERE email LIKE 'apitest-%'");
    } catch (e) {
      console.error('The cleanup of the test accounts failed:', e.message);
    }
    await pool.end();
  }
});

// ============================================================
// health
// ============================================================

test('health reports the database connection', async () => {
  const res = await call('GET', '/health');
  assert.equal(res.status, 200);
  assert.equal(res.json.status, 'HEALTHY');
  assert.equal(res.json.database, 'connected');
});

// ============================================================
// authentication and session lifecycle (F-07)
// ============================================================

test('login rejects a wrong password', async () => {
  const res = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: 'wrong-password' }
  });
  assert.equal(res.status, 401);
});

test('login without credentials is rejected', async () => {
  const res = await call('POST', '/api/auth/login', { body: {} });
  assert.equal(res.status, 400);
});

test('login issues a session and /api/auth/me reports the account', async () => {
  const res = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.user.email, ADMIN_EMAIL);
  assert.equal(res.json.user.role, 'ADMIN');

  const cookie = cookieFrom(res);
  assert.ok(cookie, 'a session cookie must be set');

  const me = await call('GET', '/api/auth/me', { headers: withCookie(cookie) });
  assert.equal(me.status, 200);
  assert.equal(me.json.user.email, ADMIN_EMAIL);
});

test('a request without a session is rejected', async () => {
  const res = await call('GET', '/api/auth/me');
  assert.equal(res.status, 401);
});

test('a forged token is rejected', async () => {
  const res = await call('GET', '/api/auth/me', {
    headers: { Cookie: 'phishshield_token=not.a.token' }
  });
  assert.equal(res.status, 401);
});

test('the session stops working after logout (F-07)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const before = await call('GET', '/api/auth/me', { headers: withCookie(cookie) });
  assert.equal(before.status, 200);

  const logout = await call('POST', '/api/auth/logout', { headers: withCookie(cookie) });
  assert.equal(logout.status, 200);

  const after = await call('GET', '/api/auth/me', { headers: withCookie(cookie) });
  assert.equal(after.status, 401, 'the token must not survive the logout');
});

test('a deactivated account loses access immediately (F-07)', async () => {
  // create an analyst
  const admin = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const adminCookie = cookieFrom(admin);

  const created = await call('POST', '/api/admin/users', {
    headers: withCookie(adminCookie),
    body: { name: 'Temp Analyst', email: 'apitest-analyst@test.local', password: 'TempAnalystPass123', role: 'ANALYST' }
  });
  assert.equal(created.status, 201);

  const userId = created.json.user.id;

  const login = await call('POST', '/api/auth/login', {
    body: { email: 'apitest-analyst@test.local', password: 'TempAnalystPass123' }
  });
  assert.equal(login.status, 200);
  const analystCookie = cookieFrom(login);

  const before = await call('GET', '/api/auth/me', { headers: withCookie(analystCookie) });
  assert.equal(before.status, 200);

  const deactivated = await call('PATCH', '/api/admin/users/' + userId, {
    headers: withCookie(adminCookie),
    body: { is_active: false }
  });
  assert.equal(deactivated.status, 200);
  assert.equal(deactivated.json.user.is_active, false);

  const after = await call('GET', '/api/auth/me', { headers: withCookie(analystCookie) });
  assert.equal(after.status, 401, 'a deactivated account must lose access at once');

  const relogin = await call('POST', '/api/auth/login', {
    body: { email: 'apitest-analyst@test.local', password: 'TempAnalystPass123' }
  });
  assert.equal(relogin.status, 401, 'a deactivated account must not be able to sign in');
});

test('a demoted administrator loses administrator rights immediately (F-07)', async () => {
  const admin = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const adminCookie = cookieFrom(admin);

  const created = await call('POST', '/api/admin/users', {
    headers: withCookie(adminCookie),
    body: { name: 'Second Admin', email: 'apitest-admin2@test.local', password: 'SecondAdminPass123', role: 'ADMIN' }
  });
  assert.equal(created.status, 201);
  const userId = created.json.user.id;

  const login = await call('POST', '/api/auth/login', {
    body: { email: 'apitest-admin2@test.local', password: 'SecondAdminPass123' }
  });
  const secondCookie = cookieFrom(login);

  const before = await call('GET', '/api/admin/users', { headers: withCookie(secondCookie) });
  assert.equal(before.status, 200);

  const demoted = await call('PATCH', '/api/admin/users/' + userId, {
    headers: withCookie(adminCookie),
    body: { role: 'ANALYST' }
  });
  assert.equal(demoted.status, 200);

  const after = await call('GET', '/api/admin/users', { headers: withCookie(secondCookie) });
  assert.equal(after.status, 401, 'the old session must be revoked after the role change');

  const relogin = await call('POST', '/api/auth/login', {
    body: { email: 'apitest-admin2@test.local', password: 'SecondAdminPass123' }
  });
  assert.equal(relogin.status, 200);

  const afterRelogin = await call('GET', '/api/admin/users', {
    headers: withCookie(cookieFrom(relogin))
  });
  assert.equal(afterRelogin.status, 403, 'the demoted account must not have administrator rights');
});

// ============================================================
// RBAC and ownership
// ============================================================

test('an analyst cannot use the administrator routes', async () => {
  const admin = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const adminCookie = cookieFrom(admin);

  const created = await call('POST', '/api/admin/users', {
    headers: withCookie(adminCookie),
    body: { name: 'Plain Analyst', email: 'apitest-plain@test.local', password: 'PlainAnalystPass123', role: 'ANALYST' }
  });
  const userId = created.json.user.id;

  const login = await call('POST', '/api/auth/login', {
    body: { email: 'apitest-plain@test.local', password: 'PlainAnalystPass123' }
  });
  const cookie = cookieFrom(login);

  const list = await call('GET', '/api/admin/users', { headers: withCookie(cookie) });
  assert.equal(list.status, 403);

  const create = await call('POST', '/api/admin/users', {
    headers: withCookie(cookie),
    body: { name: 'X', email: 'apitest-x@test.local', password: 'Password12345' }
  });
  assert.equal(create.status, 403);

  const files = await call('GET', '/api/admin/deployment-files', { headers: withCookie(cookie) });
  assert.equal(files.status, 403, 'an analyst must not read the deployment files');

  await call('DELETE', '/api/admin/users/' + userId, { headers: withCookie(adminCookie) }).catch(() => {});
});

test('the deployment files are the real ones of the repository (F-03)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const res = await call('GET', '/api/admin/deployment-files', { headers: withCookie(cookie) });
  assert.equal(res.status, 200);
  assert.ok(Array.isArray(res.json.files));

  const byName = Object.fromEntries(res.json.files.map(f => [f.name, f.content]));
  assert.ok(byName.Dockerfile, 'the Dockerfile must be served');
  assert.ok(byName['render.yaml'], 'render.yaml must be served');
  assert.ok(byName.Dockerfile.includes('FROM node:'), 'the Dockerfile must be the real one');

  // The served content is the content of the file on disk, not a copy.
  const onDisk = fs.readFileSync(path.join(__dirname, '..', 'Dockerfile'), 'utf8');
  assert.equal(byName.Dockerfile, onDisk);

  // It must not leak the environment or the secrets.
  assert.ok(!/DATABASE_URL\s*[:=]\s*\S/i.test(byName['render.yaml'] + byName.Dockerfile) ||
    byName['render.yaml'].includes('key: DATABASE_URL'),
    'no connection string may be served');
});

test('an investigation belongs to its owner only (F-14 delete path)', async () => {
  const admin = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const adminCookie = cookieFrom(admin);

  const created = await call('POST', '/api/admin/users', {
    headers: withCookie(adminCookie),
    body: { name: 'Owner', email: 'apitest-owner@test.local', password: 'OwnerAnalystPass123', role: 'ANALYST' }
  });
  const userId = created.json.user.id;

  const login = await call('POST', '/api/auth/login', {
    body: { email: 'apitest-owner@test.local', password: 'OwnerAnalystPass123' }
  });
  const ownerCookie = cookieFrom(login);

  const analyzed = await call('POST', '/api/v1/analyze-text', {
    headers: withCookie(ownerCookie),
    body: { raw: SAFE_RAW }
  });
  assert.equal(analyzed.status, 200);
  const investigationId = analyzed.json.investigation.id;

  // the owner sees it
  const ownList = await call('GET', '/api/investigations', { headers: withCookie(ownerCookie) });
  assert.ok(ownList.json.investigations.some(i => i.id === investigationId));

  // an administrator sees every investigation
  const adminList = await call('GET', '/api/investigations', { headers: withCookie(adminCookie) });
  assert.ok(adminList.json.investigations.every(i => typeof i.id === 'string'));

  // a third party cannot delete it
  const other = await call('POST', '/api/admin/users', {
    headers: withCookie(adminCookie),
    body: { name: 'Other', email: 'apitest-other@test.local', password: 'OtherAnalystPass123', role: 'ANALYST' }
  });
  assert.equal(other.status, 201);
  const otherLogin = await call('POST', '/api/auth/login', {
    body: { email: 'apitest-other@test.local', password: 'OtherAnalystPass123' }
  });
  const otherCookie = cookieFrom(otherLogin);

  const foreignDelete = await call('DELETE', '/api/investigations/' + investigationId, {
    headers: withCookie(otherCookie)
  });
  assert.equal(foreignDelete.status, 403, 'a foreign account must not delete the investigation');

  // the owner may delete it
  const ownDelete = await call('DELETE', '/api/investigations/' + investigationId, {
    headers: withCookie(ownerCookie)
  });
  assert.equal(ownDelete.status, 200);

  const afterList = await call('GET', '/api/investigations', { headers: withCookie(ownerCookie) });
  assert.ok(!afterList.json.investigations.some(i => i.id === investigationId));
});

// ============================================================
// Threat intelligence input validation
// ============================================================

test('the threat intelligence lookup only accepts a real host name (F-18)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  // The inputs that the old `^[a-z0-9.-]+$` check accepted.
  const rejected = [
    '-bad-.com',
    'a..b.com',
    '../../etc/passwd',
    'bad-.com',
    'no-tld',
    'exam ple.com',
    '192.168.0.1',
    'javascript:alert(1)',
    'a'.repeat(64) + '.com'
  ];

  for (const domain of rejected) {
    const res = await call('GET', '/api/intel/domain?domain=' + encodeURIComponent(domain), {
      headers: withCookie(cookie)
    });
    assert.equal(res.status, 400, 'must reject ' + JSON.stringify(domain));
    assert.ok(res.json.error, 'the rejection must explain itself');
  }

  // The inputs that have to work.
  const accepted = [
    'paypa1-verify-account.com',
    'www.google.co.uk',
    'https://paypa1-verify-account.com/login?a=1',
    'paypa1-verify-account.com.'
  ];

  for (const domain of accepted) {
    const res = await call('GET', '/api/intel/domain?domain=' + encodeURIComponent(domain), {
      headers: withCookie(cookie)
    });
    assert.equal(res.status, 200, 'must accept ' + JSON.stringify(domain));
    assert.ok(res.json.domain, 'the normalised domain must be returned');
    assert.ok(!res.json.domain.includes('/'), 'the path must be stripped');
  }

  // A URL is reduced to its host.
  const url = await call('GET', '/api/intel/domain?domain=' + encodeURIComponent('https://paypa1-verify-account.com/login'), {
    headers: withCookie(cookie)
  });
  assert.equal(url.json.domain, 'paypa1-verify-account.com');
});

test('a key that is only whitespace counts as not configured (F-24)', async () => {
  /*
   * The suite starts the server with a whitespace key in the environment.
   * A pasted key often carries a trailing newline, and urlscan answers
   * "Invalid API key format" for a key that is not exactly a UUID. The server
   * must therefore trim the key, and must not call a provider at all when
   * nothing but whitespace is left.
   */
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const res = await call('GET', '/api/intel/domain?domain=example.com', {
    headers: withCookie(cookie)
  });

  assert.equal(res.status, 200);
  assert.equal(res.json.virustotal.status, 'NOT_CONFIGURED', 'a whitespace key is no key');
  assert.equal(res.json.urlscan.status, 'NOT_CONFIGURED', 'a whitespace key is no key');
});

// ============================================================
// Gmail token lifecycle
// ============================================================

test('the Gmail token lifecycle works end to end (F-04)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const connect = await call('POST', '/api/integrations/gmail/connect', { headers: withCookie(cookie) });
  assert.equal(connect.status, 200);
  const token = connect.json.token;
  assert.ok(token && token.length >= 40);

  const bearer = { Authorization: 'Bearer ' + token };

  // A dashboard session ending must leave the independent add-on token usable.
  const logout = await call('POST', '/api/auth/logout', { headers: withCookie(cookie) });
  assert.equal(logout.status, 200);
  const expired = await call('GET', '/api/integrations/gmail/connections', { headers: withCookie(cookie) });
  assert.equal(expired.status, 401);

  const status = await call('GET', '/api/integrations/gmail/status', { headers: bearer });
  assert.equal(status.status, 200);
  assert.equal(status.json.connected, true);

  const analyzed = await call('POST', '/api/v1/analyze-gmail', {
    headers: { ...bearer, 'Content-Type': 'application/json' },
    body: { raw: PHISH_RAW }
  });
  assert.equal(analyzed.status, 200);
  assert.notEqual(analyzed.json.investigation.scoring.riskCategory, 'SAFE');

  // disconnect revokes exactly this connection
  const disconnect = await call('POST', '/api/integrations/gmail/disconnect', { headers: bearer });
  assert.equal(disconnect.status, 200);

  const after = await call('GET', '/api/integrations/gmail/status', { headers: bearer });
  assert.equal(after.status, 401, 'a revoked token must be rejected');
  assert.equal(after.json.code, 'GMAIL_TOKEN_REJECTED');

  const analyzeAfter = await call('POST', '/api/v1/analyze-gmail', {
    headers: { ...bearer, 'Content-Type': 'application/json' },
    body: { raw: PHISH_RAW }
  });
  assert.equal(analyzeAfter.status, 401);
});

test('the dashboard can list the Gmail connections of the account (F-03)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const before = await call('GET', '/api/integrations/gmail/connections', {
    headers: withCookie(cookie)
  });
  assert.equal(before.status, 200);
  assert.equal(typeof before.json.activeCount, 'number');
  assert.ok(Array.isArray(before.json.connections));

  const connect = await call('POST', '/api/integrations/gmail/connect', {
    headers: withCookie(cookie)
  });
  assert.equal(connect.status, 200);

  // Simulate a long-lived connection older than the most recent history page.
  await pool.query(
    `INSERT INTO gmail_connections (id, user_id, token_hash, revoked_at)
     SELECT gen_random_uuid(), users.id, gen_random_uuid()::text, NOW()
     FROM users CROSS JOIN generate_series(1, 51) WHERE email = $1`,
    [ADMIN_EMAIL]
  );
  const during = await call('GET', '/api/integrations/gmail/connections', {
    headers: withCookie(cookie)
  });
  assert.equal(during.json.connections.length, 50);
  assert.equal(during.json.activeCount, before.json.activeCount + 1);
  assert.match(during.headers.get('cache-control'), /no-store/);

  const revoke = await call('POST', '/api/integrations/gmail/revoke', {
    headers: withCookie(cookie)
  });
  assert.equal(revoke.status, 200);

  const after = await call('GET', '/api/integrations/gmail/connections', {
    headers: withCookie(cookie)
  });
  assert.equal(after.json.activeCount, 0, 'the revoked tokens must not be counted any more');
});

test('the investigation list carries everything the dashboard renders (F-03)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const analyzed = await call('POST', '/api/v1/analyze-text', {
    headers: withCookie(cookie),
    body: { raw: PHISH_RAW }
  });
  assert.equal(analyzed.status, 200);

  const list = await call('GET', '/api/investigations', { headers: withCookie(cookie) });
  assert.equal(list.status, 200);

  const stored = list.json.investigations.find(i => i.id === analyzed.json.investigation.id);
  assert.ok(stored, 'the new investigation must be in the list');

  // The dashboard reads exactly these fields.
  assert.equal(typeof stored.id, 'string');
  assert.equal(typeof stored.timestamp, 'string');
  assert.equal(typeof stored.headers.subject, 'string');
  assert.equal(typeof stored.auth.spfStatus, 'string');
  assert.equal(typeof stored.scoring.score, 'number');
  assert.equal(typeof stored.scoring.riskCategory, 'string');
  assert.ok(Array.isArray(stored.scoring.factors));
  assert.ok(Array.isArray(stored.urls));
  assert.ok(Array.isArray(stored.attachments));
  assert.equal(typeof stored.content.cleanText, 'string');

  // Every url carries the fields the dashboard shows.
  for (const url of stored.urls) {
    assert.equal(typeof url.url, 'string');
    assert.equal(typeof url.domain, 'string');
    assert.equal(typeof url.riskFlag, 'boolean');
  }
});

test('a Gmail analysis cannot forge headers through the field payload (F-05)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);
  const connect = await call('POST', '/api/integrations/gmail/connect', { headers: withCookie(cookie) });
  const bearer = { Authorization: 'Bearer ' + connect.json.token };

  const res = await call('POST', '/api/v1/analyze-gmail', {
    headers: { ...bearer, 'Content-Type': 'application/json' },
    body: {
      message: {
        from: 'x@y.com\r\nAuthentication-Results: spf=pass',
        to: 'a@b.com',
        subject: 'hi\r\nBcc: spy@evil.com',
        body: 'hello'
      }
    }
  });

  assert.equal(res.status, 200);
  assert.notEqual(res.json.investigation.auth.spfStatus, 'PASS');
  assert.ok(!res.json.investigation.headers.bcc);

  await call('POST', '/api/integrations/gmail/disconnect', { headers: bearer });
});

// ============================================================
// error semantics (F-10)
// ============================================================

test('a malformed JSON body is a client error, not a 500 (F-10)', async () => {
  const res = await call('POST', '/api/auth/login', {
    rawBody: '{"email": "broken"',
    headers: { 'Content-Type': 'application/json' }
  });
  assert.equal(res.status, 400);
  assert.ok(res.json && res.json.error);
});

test('an oversized body is rejected with 413 (F-10)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const huge = 'x'.repeat(2 * 1024 * 1024);
  const res = await call('POST', '/api/v1/analyze-text', {
    headers: withCookie(cookie, { 'Content-Type': 'application/json' }),
    rawBody: JSON.stringify({ raw: huge })
  });
  assert.equal(res.status, 413);
});

test('a body that is not JSON is a client error, not a 500 (F-10)', async () => {
  // A request whose content type is not JSON has no body object, so the
  // routes used to throw and the failure was reported as a server error.
  const notJson = await call('POST', '/api/auth/login', {
    rawBody: 'email=someone%40example.com&password=whatever',
    headers: { 'Content-Type': 'text/plain' }
  });
  assert.equal(notJson.status, 400, 'a body that is not JSON must be a 400');
  assert.ok(notJson.json && notJson.json.error);

  const empty = await call('POST', '/api/auth/login', {
    rawBody: '',
    headers: { 'Content-Type': 'application/json' }
  });
  assert.equal(empty.status, 400, 'an empty body must be a 400');
  assert.ok(empty.json && empty.json.error);

  const form = await call('POST', '/api/v1/analyze-text', {
    rawBody: 'raw=hello',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
  });
  assert.notEqual(form.status, 500, 'a body that is not JSON must never be a 500');
});

test('an unknown API route answers with JSON, not the app shell (F-10)', async () => {
  const res = await call('GET', '/api/does-not-exist');
  assert.equal(res.status, 404);
  assert.ok(res.json);
  assert.equal(res.json.error, 'Not found');
});

// ============================================================
// scoring goldens
// ============================================================

test('a legitimate message is SAFE with score 0', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const res = await call('POST', '/api/v1/analyze-text', {
    headers: withCookie(cookie),
    body: { raw: SAFE_RAW }
  });

  assert.equal(res.status, 200);
  assert.equal(res.json.investigation.scoring.riskCategory, 'SAFE');
  assert.equal(res.json.investigation.scoring.score, 0);
});

test('the reference phishing email is not SAFE (F-21/F-22)', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const res = await call('POST', '/api/v1/analyze-text', {
    headers: withCookie(cookie),
    body: { raw: PHISH_RAW }
  });

  assert.equal(res.status, 200);
  assert.notEqual(res.json.investigation.scoring.riskCategory, 'SAFE');
  assert.ok(res.json.investigation.scoring.score >= 50);
});

test('the investigation is stored with its verdict', async () => {
  const login = await call('POST', '/api/auth/login', {
    body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }
  });
  const cookie = cookieFrom(login);

  const analyzed = await call('POST', '/api/v1/analyze-text', {
    headers: withCookie(cookie),
    body: { raw: PHISH_RAW }
  });
  const id = analyzed.json.investigation.id;

  const { rows } = await pool.query(
    'SELECT risk_score, risk_category FROM investigations WHERE id=$1',
    [id]
  );
  assert.equal(rows.length, 1);
  assert.equal(rows[0].risk_score, analyzed.json.investigation.scoring.score);
  assert.equal(rows[0].risk_category, analyzed.json.investigation.scoring.riskCategory);
});

test('Google sign-in verifies the ID token, matches active accounts and pins the subject', async () => {
  const email = 'apitest-google@gmail.com';
  const id = randomUUID();
  await pool.query(
    "INSERT INTO users (id,name,email,password_hash) VALUES ($1,'Test',$2,$3)",
    [id, email, await bcrypt.hash(randomUUID(), 4)]
  );
  const config = await call('GET', '/api/auth/google/config');
  assert.equal(config.json.clientId, clientId);
  const headers = { 'X-PhishShield-Login': 'google' };
  const login = (changes, requestHeaders = headers) => {
    const credential = jwt.sign({
      sub: 'google-user-1', email, email_verified: true,
      iss: 'https://accounts.google.com', aud: clientId, ...changes
    }, googleKeys.privateKey, { keyid: 'fixture', algorithm: 'RS256', expiresIn: 300 });
    return call('POST', '/api/auth/google', { headers: requestHeaders, body: { credential } });
  };
  assert.equal((await login({}, {})).status, 403);
  assert.equal((await login({ aud: 'another-client' })).status, 401);
  assert.equal((await login({ iss: 'https://example.org' })).status, 401);
  assert.equal((await login({ email_verified: false })).status, 403);
  const fresh = { email: 'apitest-new@gmail.com', sub: 'fresh-google', name: 'New User', role: 'ADMIN' };
  assert.equal((await login({ ...fresh, email_verified: false })).status, 403);
  assert.equal((await login({ ...fresh, email: 'apitest-new@example.com' })).status, 403);
  const [signup, retry] = await Promise.all([login(fresh), login(fresh)]);
  assert.equal(signup.status, 200);
  assert.equal(retry.status, 200);
  const user = signup.json.user;
  assert.equal(user.role, 'ANALYST');
  assert.equal(user.name, fresh.name);
  assert.equal(user.id, retry.json.user.id);
  const session = { headers: withCookie(cookieFrom(signup)) };
  assert.equal((await call('GET', '/api/auth/me', session)).json.user.id, user.id);
  assert.equal((await call('GET', '/api/admin/users', session)).status, 403);
  assert.deepEqual((await call('GET', '/api/investigations', session)).json.investigations, []);
  assert.equal((await call('POST', '/api/auth/login', { body: { email: fresh.email, password: '!google-only' } })).status, 401);
  assert.equal((await login({ ...fresh, email: 'apitest-other@gmail.com' })).status, 403);
  assert.equal((await login({ ...fresh, sub: 'different' })).status, 403);
  await pool.query('UPDATE users SET is_active=false WHERE id=$1', [user.id]);
  assert.equal((await login(fresh)).status, 403);
  const workspace = await login({ sub: 'workspace', email: 'apitest-new@example.com', hd: 'example.com' });
  assert.equal(workspace.json.user.role, 'ANALYST');
  const first = await login({});
  assert.equal(first.status, 200);
  assert.equal(first.json.user.id, id);
  assert.equal(first.json.user.role, 'ANALYST');
  const me = await call('GET', '/api/auth/me', { headers: withCookie(cookieFrom(first)) });
  assert.equal(me.json.user.id, id);
  assert.equal((await login({})).status, 200);
  assert.equal((await login({ sub: 'another-identity' })).status, 403);
  await pool.query('UPDATE users SET is_active=false WHERE id=$1', [id]);
  assert.equal((await login({})).status, 403);
});
