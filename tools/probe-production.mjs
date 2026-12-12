/*
 * Live probes against the deployed service.
 *
 * Everything in here works without any secret: it exercises the public
 * surface of the deployment, the error semantics and the static exposure.
 * Run with: node tools/probe-production.mjs [baseUrl]
 */
const BASE = process.argv[2] || 'https://phishshield-app.onrender.com';

let pass = 0;
let fail = 0;

function check(label, ok, detail) {
  if (ok) { pass++; console.log('PASS  ' + label + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL  ' + label + (detail ? ' — ' + detail : '')); }
}

async function req(method, p, { body, headers = {}, rawBody } = {}) {
  const opts = { method, headers: { ...headers } };
  if (rawBody !== undefined) {
    opts.body = rawBody;
    if (!opts.headers['Content-Type']) opts.headers['Content-Type'] = 'application/json';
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

console.log('--- live probes against ' + BASE + ' ---\n');

// 1. Health
{
  const res = await req('GET', '/health');
  const body = res.json || {};
  check('health reports HEALTHY', res.status === 200 && body.status === 'HEALTHY', 'status ' + res.status + ' ' + JSON.stringify(body));
  check('health reports the database as connected', body.database === 'connected', String(body.database));
}

// 2. The static exposure of the project directory
for (const p of ['/server.js', '/package.json', '/package-lock.json', '/db/schema.sql', '/lib/analysis.js', '/tests/api.test.js', '/gmail-addon/Code.gs', '/.env', '/node_modules/express/package.json', '/.git/config']) {
  const res = await req('GET', p);
  check('the project file ' + p + ' is not served', res.status === 404, 'status ' + res.status);
}

// 3. The assets that the dashboard needs
for (const p of ['/', '/index.html', '/assets/dashboard.js', '/assets/vendor/react.production.min.js', '/assets/vendor/tailwind.js', '/assets/vendor/jspdf.umd.min.js', '/assets/vendor/fontawesome/all.min.css', '/assets/vendor/webfonts/fa-solid-900.woff2', '/assets/vendor/fonts/jakarta-sans.woff2', '/phishshield-logo.png']) {
  const res = await req('GET', p);
  check('the asset ' + p + ' is served', res.status === 200, 'status ' + res.status);
}

// 4. Only Google Identity Services can appear as an external source
{
  const res = await req('GET', '/');
  const csp = res.headers.get('content-security-policy') || '';
  const foreign = (csp.match(/https?:\/\/[^;\s]+/g) || [])
    .filter(url => !['https://accounts.google.com/gsi/', 'https://accounts.google.com/gsi/client', 'https://accounts.google.com/gsi/style'].includes(url));
  check('only Google Identity Services is allowed as an external CSP source', foreign.length === 0, foreign.join(', ') || 'none');
}

// 5. The page loads nothing from a CDN
{
  const res = await req('GET', '/');
  const external = [...res.text.matchAll(/<(?:script|link)[^>]+(?:src|href)\s*=\s*["'](https?:\/\/[^"']+)["']/gi)].map(m => m[1]);
  check('the page loads no third party origin', external.length === 0, external.join(', ') || 'none');
  check('the page no longer transpiles in the browser', !/text\/babel/.test(res.text));
}

// 6. An unknown API route answers with JSON, not the app shell
{
  const res = await req('GET', '/api/does-not-exist');
  check('an unknown API route answers with a JSON 404', res.status === 404 && res.json !== null && res.json.error === 'Not found', 'status ' + res.status + ' ' + res.text.slice(0, 60));
}

// 7. The error semantics
{
  const malformed = await req('POST', '/api/auth/login', { rawBody: '{"email": "a", ' });
  check('a malformed JSON body is a 400', malformed.status === 400, 'status ' + malformed.status);

  const oversized = await req('POST', '/api/v1/analyze-text', { rawBody: JSON.stringify({ raw: 'x'.repeat(2 * 1024 * 1024) }) });
  check('an oversized body is a 413', oversized.status === 413, 'status ' + oversized.status);

  const notJson = await req('POST', '/api/auth/login', { rawBody: 'email=a&password=b', headers: { 'Content-Type': 'text/plain' } });
  check('a body that is not JSON is a 400', notJson.status === 400, 'status ' + notJson.status);

  const noBody = await req('POST', '/api/auth/login', { rawBody: '', headers: { 'Content-Type': 'application/json' } });
  check('an empty JSON body is a 400', noBody.status === 400, 'status ' + noBody.status);
}

// 8. The authentication
{
  const noCreds = await req('POST', '/api/auth/login', { body: {} });
  check('a sign-in without credentials is a 400', noCreds.status === 400, 'status ' + noCreds.status);

  /*
   * The address of the real administrator is deliberately not part of the
   * repository. The server answers an unknown account and a wrong password
   * with the same generic 401 ("Invalid email or password"), so the probe
   * uses an address that does not exist. Set PROBE_ADMIN_EMAIL to check a
   * real account as well.
   */
  const probeEmail = process.env.PROBE_ADMIN_EMAIL || 'probe-nonexistent-account@example.invalid';
  const wrong = await req('POST', '/api/auth/login', { body: { email: probeEmail, password: 'definitely-not-the-password' } });
  check('a sign-in with a wrong password is a 401', wrong.status === 401, 'status ' + wrong.status);
  check('the answer does not reveal whether the account exists', wrong.json && wrong.json.error === 'Invalid email or password', wrong.json ? wrong.json.error : 'no body');

  const noSession = await req('GET', '/api/investigations');
  check('a request without a session is a 401', noSession.status === 401, 'status ' + noSession.status);

  const forged = await req('GET', '/api/auth/me', { headers: { Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' } });
  check('a forged token is a 401', forged.status === 401, 'status ' + forged.status);
}

// 9. The bearer routes of the Gmail add-on
{
  const status = await req('GET', '/api/integrations/gmail/status', { headers: { Authorization: 'Bearer not-a-real-token' } });
  check('a bogus Gmail token is refused', status.status === 401 || status.status === 404, 'status ' + status.status);

  const disconnect = await req('POST', '/api/integrations/gmail/disconnect', { headers: { Authorization: 'Bearer not-a-real-token' } });
  check('disconnecting a bogus Gmail token is refused', disconnect.status === 401 || disconnect.status === 404, 'status ' + disconnect.status);
}

// 10. The Intel route validates its input
{
  const noSession = await req('GET', '/api/intel/domain?domain=example.com');
  check('the Intel route needs a session', noSession.status === 401, 'status ' + noSession.status);
}

console.log('\nlive probe: ' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
