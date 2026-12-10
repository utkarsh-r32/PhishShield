/*
 * Checks the static landing page in site/.
 *
 * The static Render service publishes this directory. The page must stay a
 * plain page: no script, no third party origin, no file that is not part of
 * the directory. Run with: node tools/check-static-site.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SITE = path.join(ROOT, 'site');
const PAGE = path.join(SITE, 'index.html');

let pass = 0;
let fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('PASS  ' + label + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL  ' + label + (detail ? ' — ' + detail : '')); }
}

if (!fs.existsSync(PAGE)) {
  console.error('FAIL  site/index.html is missing');
  process.exit(1);
}

const html = fs.readFileSync(PAGE, 'utf8');

// 1. No script of any kind
check('the page contains no script tag', !/<script\b/i.test(html));
check('the page contains no inline event handler', !/\son[a-z]+\s*=/i.test(html));
check('the page contains no javascript: URL', !/javascript:/i.test(html));

// 2. No third party origin
const external = [...html.matchAll(/(?:src|href)\s*=\s*["'](https?:\/\/[^"']+)["']/gi)].map(m => m[1]);
const foreign = external.filter(u => !/^https:\/\/phishshield-app\.onrender\.com\//.test(u));
check('the page loads no third party origin', foreign.length === 0, foreign.join(', ') || 'none');
check('the page loads nothing over http', !/["']http:\/\//i.test(html));

// 3. The content security policy forbids scripts
const cspMatch = html.match(/http-equiv=["']Content-Security-Policy["'][^>]*content=(?:"([^"]*)"|'([^']*)')/i);
const csp = (cspMatch && (cspMatch[1] || cspMatch[2])) || '';
check('the page declares a content security policy', csp.length > 0);
check('the policy denies every source by default', /default-src\s+'none'/.test(csp), csp);
check('the policy does not allow scripts', !/script-src[^;]*'unsafe-inline'/i.test(csp) && !/script-src[^;]*https?:/i.test(csp));
check('the policy forbids framing', /frame-ancestors\s+'none'/.test(csp));
check('the policy forbids form submissions', /form-action\s+'none'/.test(csp));

// 4. Every local file it references exists
const local = [...html.matchAll(/(?:src|href)\s*=\s*["'](?!https?:|\/|#|mailto:)([^"']+)["']/gi)].map(m => m[1]);
for (const ref of local) {
  const file = path.join(SITE, ref.split('?')[0].split('#')[0]);
  check('the referenced file ' + ref + ' exists', fs.existsSync(file));
}

// 5. The directory holds nothing but the page and its images
const entries = fs.readdirSync(SITE).filter(e => e !== 'README.md');
const unexpected = entries.filter(e => e !== 'index.html' && !/\.(png|svg|jpg|jpeg|webp|ico|css|woff2?)$/i.test(e));
check('the directory holds no source file', unexpected.length === 0, unexpected.join(', ') || 'none');

const scripts = entries.filter(e => /\.(js|mjs|cjs|ts|jsx|map)$/i.test(e));
check('the directory holds no script', scripts.length === 0, scripts.join(', ') || 'none');

// 6. The page points at the live service
check('the page links to the live dashboard', html.includes('https://phishshield-app.onrender.com/'));

console.log('\nstatic site check: ' + pass + ' check(s) passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
