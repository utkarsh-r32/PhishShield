/*
 * Checks the static Render service (https://phishshield-site.onrender.com).
 *
 * It passes when the publish directory of the service is set to "site": the
 * landing page is served, and nothing of the repository is.
 * Run with: node tools/probe-static-site.mjs [baseUrl]
 */
const BASE = process.argv[2] || 'https://phishshield-site.onrender.com';

let pass = 0;
let fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('PASS  ' + label + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL  ' + label + (detail ? ' — ' + detail : '')); }
}

async function req(p) {
  const res = await fetch(BASE + p, { redirect: 'manual' });
  const text = await res.text();
  return { status: res.status, text, headers: res.headers };
}

console.log('--- static site probe against ' + BASE + ' ---\n');

// 1. The landing page
const root = await req('/');
check('the landing page is served', root.status === 200, 'status ' + root.status);
check('the landing page is the landing page and not the dashboard shell',
  /An email that looks ordinary can still be an attack\./.test(root.text),
  root.text.includes('Sign in to the forensic analysis console') ? 'this is the dashboard shell' : 'landing page');
check('the landing page carries no script', !/<script\b/i.test(root.text));
check('the landing page loads no third party origin',
  !/(?:src|href)\s*=\s*["']https?:\/\/(?!phishshield-app\.onrender\.com)/i.test(root.text));

// 1b. The page and its logo
const page = await req('/index.html');
check('the landing page is also served as /index.html', page.status === 200, 'status ' + page.status);
const logo = await req('/phishshield-logo.png');
check('the logo is served', logo.status === 200 && logo.headers.get('content-type') === 'image/png',
  'status ' + logo.status + ' type ' + logo.headers.get('content-type'));

// 2. The repository must not be published any more
const leaks = [
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/db/schema.sql',
  '/lib/analysis.js',
  '/tests/api.test.js',
  '/gmail-addon/Code.gs',
  '/AUDIT_REPORT.md',
  '/OWNER_ACTIONS.md',
  '/README.md',
  '/Dockerfile',
  '/render.yaml',
  '/assets/dashboard.js',
  '/dashboard/app.jsx',
  '/tools/e2e-ui.mjs',
  '/node_modules/express/package.json',
  '/.env',
  '/.git/config',
  '/site/index.html',
  '/site/phishshield-logo.png'
];
for (const p of leaks) {
  const res = await req(p);
  check('the project file ' + p + ' is not served', res.status === 404, 'status ' + res.status);
}

console.log('\nstatic site probe: ' + pass + ' passed, ' + fail + ' failed');
if (fail) {
  console.log('\nThe publish directory of the static service is probably still the repository root.');
  console.log('Render dashboard -> the static site -> Settings -> Publish Directory -> site');
}
process.exit(fail ? 1 : 0);
