/* The end to end check of the dashboard in a real browser.
 *
 * It drives the dashboard with the Chrome DevTools Protocol: it signs in,
 * analyses the reference phishing message, reads the verdict, the factors,
 * the history and the report, checks the Gmail card and the role gating.
 *
 *   node tools/e2e-ui.mjs [baseUrl] [email] [password]
 */
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createConnection } from 'node:net';

const BASE = process.argv[2] || 'http://127.0.0.1:3216';
const EMAIL = process.argv[3] || 'admin@test.local';
const PASSWORD = process.argv[4] || 'TestAdminPass123';

const CHROME = [
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe'
].find(p => existsSync(p));

if (!CHROME) {
  console.error('no browser was found (Edge or Chrome)');
  process.exit(2);
}

let pass = 0;
let fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('PASS  ' + label + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL  ' + label + (detail ? ' — ' + detail : '')); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// --- the browser ----------------------------------------------------------------
const profile = mkdtempSync(path.join(tmpdir(), 'phishshield-e2e-'));
const port = 9222 + Math.floor(Math.random() * 500);
const child = spawn(CHROME, [
  '--headless=new',
  '--disable-gpu',
  '--no-first-run',
  '--no-default-browser-check',
  '--disable-extensions',
  '--window-size=1440,900',
  '--remote-debugging-port=' + port,
  '--user-data-dir=' + profile,
  'about:blank'
], { stdio: 'ignore', windowsHide: true });

function waitForPort(p, ms) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tryIt = () => {
      const s = createConnection({ port: p, host: '127.0.0.1' });
      s.once('connect', () => { s.destroy(); resolve(true); });
      s.once('error', () => {
        s.destroy();
        if (Date.now() - started > ms) reject(new Error('the browser did not start'));
        else setTimeout(tryIt, 200);
      });
    };
    tryIt();
  });
}

await waitForPort(port, 20000);

const list = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json();
let target = list.find(t => t.type === 'page');
if (!target) {
  const created = await (await fetch('http://127.0.0.1:' + port + '/json/new?about:blank', { method: 'PUT' })).json();
  target = created;
}

const ws = new WebSocket(target.webSocketDebuggerUrl);
let nextId = 1;
const pending = new Map();
const events = [];

ws.addEventListener('message', (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) {
    const { resolve, reject } = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) reject(new Error(m.error.message));
    else resolve(m.result);
  } else if (m.method) {
    events.push(m);
    // The dashboard asks before it revokes the Gmail tokens. The run accepts.
    if (m.method === 'Page.javascriptDialogOpening') {
      send('Page.handleJavaScriptDialog', { accept: true }).catch(() => {});
    }
  }
});

await new Promise((resolve, reject) => {
  ws.addEventListener('open', resolve);
  ws.addEventListener('error', reject);
});

function send(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
    setTimeout(() => {
      if (pending.has(id)) { pending.delete(id); reject(new Error(method + ' timed out')); }
    }, 30000);
  });
}

async function evaluate(expression) {
  const r = await send('Runtime.evaluate', {
    expression: '(async function(){' + expression + '})()',
    awaitPromise: true,
    returnByValue: true
  });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + ' ' + (r.exceptionDetails.exception || {}).description);
  return r.result.value;
}

async function goto(url) {
  await send('Page.navigate', { url });
  await send('Page.addScriptToEvaluateOnNewDocument', {
    source: 'window.confirm = function(){ return true; }; window.alert = function(){};'
  });
  await sleep(2500);
}

async function screenshot(name) {
  try {
    const r = await send('Page.captureScreenshot', { format: 'png' });
    const file = path.join(profile, name + '.png');
    writeFileSync(file, Buffer.from(r.data, 'base64'));
    return file;
  } catch {
    // A download shelf or a pending download can keep the capture waiting.
    return null;
  }
}

const SET_VALUE = `
  function byText(sel, text) {
    const nodes = Array.from(document.querySelectorAll(sel));
    return nodes.find(n => (n.innerText || n.textContent || '').trim().toLowerCase().includes(text.toLowerCase())) || null;
  }
  function setValue(el, value) {
    const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
`;

const bodyText = () => evaluate('return document.body.innerText;');
const clickText = (sel, text) => evaluate(SET_VALUE + ' const n = byText("' + sel + '", "' + text + '"); if (!n) return false; n.click(); return true;');
const fillByLabel = (label, value) => evaluate(SET_VALUE + `
  const field = Array.from(document.querySelectorAll('input')).find(i => (i.name || i.id || i.placeholder || '').toLowerCase().includes('${label}'));
  if (!field) return false;
  setValue(field, ${JSON.stringify(value)});
  return true;
`);

const REFERENCE = [
  'From: "UR Bank Security" <security-alert@ur-bank-secure-login.com>',
  'Reply-To: "UR Bank Verification" <support@ur-bank-helpdesk.xyz>',
  'Return-Path: <bounce@ur-bank-secure-login.com>',
  'To: customer@urbank.com',
  'Subject: URGENT: Verify Your UR BANK Account - Action Required',
  'Date: Thu, 10 Dec 2026 09:00:00 +0000',
  'Authentication-Results: mx.urbank.com; spf=fail smtp.mailfrom=ur-bank-secure-login.com; dkim=fail header.d=urbank.com; dmarc=fail header.from=ur-bank-secure-login.com',
  'MIME-Version: 1.0',
  'Content-Type: text/plain; charset="UTF-8"',
  '',
  'Dear Valued Customer,',
  '',
  'We have detected suspicious activity on your account. To avoid suspension, you MUST verify your identity within 24 hours.',
  '',
  'Click here to verify your account immediately: http://ur-bank-verify.secure-login-check.top/authenticate?customer=12345',
  '',
  'Failure to comply will result in permanent account closure.',
  '',
  'Regards,',
  'UR Bank Security Team'
].join('\r\n');

console.log('--- end to end run against ' + BASE + ' ---\n');

await send('Page.enable');
await send('Network.enable');
await send('Runtime.enable');

try {
  // --- the sign-in
  await goto(BASE);
  let text = await bodyText();
  check('the sign-in screen is shown', /Sign in to the forensic analysis console/i.test(text));
  check('the console is not rendered without a session', !/Email Analyzer/.test(text));

  const filled = await fillByLabel('email', EMAIL);
  await fillByLabel('password', PASSWORD);
  check('the sign-in form was filled', filled);
  await clickText('button', 'Sign in');
  await sleep(3000);
  text = await bodyText();
  check('the sign-in succeeds and the console appears', !/Sign in to the forensic analysis console/i.test(text) && /Email Analyzer/.test(text), (text.match(/Signed in as \S+/) || [''])[0]);

  // --- the analysis of the reference message
  await clickText('button', 'Email Analyzer');
  await sleep(1200);
  await evaluate(SET_VALUE + `
    const details = Array.from(document.querySelectorAll('details')).find(d => /paste raw email headers/i.test(d.innerText || ''));
    if (details) { details.open = true; details.dispatchEvent(new Event('toggle')); }
    const ta = document.querySelector('textarea');
    if (!ta) return false;
    setValue(ta, ${JSON.stringify(REFERENCE)});
    return true;
  `);
  await sleep(500);
  await clickText('button', 'Analyze Raw Text');
  await sleep(5000);

  text = await bodyText();
  const score = (text.match(/(\d+)\s*\/\s*100/) || [''])[1];
  check('the analysis returns the maximum score', score === '100', score ? score + '/100' : 'no score');

  const verdict = await evaluate(`
    const el = Array.from(document.querySelectorAll('span')).find(s => (s.textContent || '').trim() === 'CRITICAL');
    return el ? el.textContent.trim() : null;
  `);
  check('the verdict is CRITICAL', verdict === 'CRITICAL', String(verdict));

  const factorCount = await evaluate(`
    const badges = Array.from(document.querySelectorAll('span')).filter(s => /^\\+\\d+$/.test((s.textContent || '').trim()));
    return badges.length;
  `);
  check('seven factors are listed', factorCount === 7, 'factors=' + factorCount);

  for (const [label, needle] of [
    ['the SPF failure is listed', /SPF Authentication Failed/i],
    ['the DMARC failure is listed', /DMARC Alignment Failed/i],
    ['the reply-to mismatch is listed', /Reply-To Address Mismatch/i],
    ['the high-risk top-level domain is listed', /High-Risk Top-Level Domain/i],
    ['the pressure language is listed', /Urgent & Pressure Language/i]
  ]) {
    check(label, needle.test(text));
  }
  await screenshot('analysis');

  // --- the history
  await clickText('button', 'Investigations');
  await sleep(2500);
  text = await bodyText();
  check('the history lists the investigation', /UR BANK Account/i.test(text));
  check('the history shows the score of the investigation', /100\s*\(CRITICAL\)/i.test(text), (text.match(/\d+\s*\([A-Z ]+\)/) || [''])[0]);

  // --- the threat intelligence
  await clickText('button', 'Threat Intel');
  await sleep(1500);
  const intelField = await evaluate(SET_VALUE + `
    const input = Array.from(document.querySelectorAll('input')).find(i => (i.placeholder || '').toLowerCase().includes('domain'));
    if (!input) return false;
    setValue(input, 'example.com');
    return true;
  `);
  if (intelField) {
    await clickText('button', 'Lookup') || await clickText('button', 'Search');
    await sleep(3500);
  }
  text = await bodyText();
  check('the intelligence lookup answers honestly', /not configured/i.test(text) || /VirusTotal|urlscan/i.test(text));

  // --- the report: the PDF is a blob, which no download event announces
  await clickText('button', 'Email Analyzer');
  await sleep(1200);
  const hasReport = await evaluate(SET_VALUE + ' return !!byText("button", "PDF Report");');
  check('the report button is there', hasReport);
  if (hasReport) {
    await evaluate(`
      window.__pdf = { blob: false, type: null, size: 0, download: false };
      const create = URL.createObjectURL.bind(URL);
      URL.createObjectURL = function(b) {
        if (b && /pdf/i.test(b.type || '')) { window.__pdf.blob = true; window.__pdf.type = b.type; window.__pdf.size = b.size; }
        return create(b);
      };
      const click = HTMLAnchorElement.prototype.click;
      HTMLAnchorElement.prototype.click = function() {
        if ((this.download || '').toLowerCase().indexOf('pdf') !== -1 || (this.href || '').indexOf('blob:') === 0) window.__pdf.download = true;
        return click.apply(this, arguments);
      };
      const dispatch = HTMLAnchorElement.prototype.dispatchEvent;
      HTMLAnchorElement.prototype.dispatchEvent = function(ev) {
        if (this.tagName === 'A' && ((this.download || '').toLowerCase().indexOf('pdf') !== -1 || (this.href || '').indexOf('blob:') === 0)) {
          window.__pdf.download = true;
          window.__pdf.href = String(this.href).slice(0, 24);
          window.__pdf.name = this.download || null;
        }
        return dispatch.apply(this, arguments);
      };
      return true;
    `);
    await clickText('button', 'PDF Report');
    await sleep(4000);
  }
  const pdf = await evaluate('return window.__pdf || null;');
  check('the report produces a PDF', !!(pdf && pdf.blob && pdf.size > 5000), pdf ? ('type=' + pdf.type + ' size=' + pdf.size + ' download=' + pdf.download + ' name=' + pdf.name) : 'no PDF was produced');
  check('the PDF is offered as a download', !!(pdf && pdf.download), pdf ? ('download=' + pdf.download) : 'no download was announced');

  // --- the Gmail card
  await clickText('button', 'Dashboard');
  await sleep(1500);
  const gmailState = await evaluate(`
    const r = await fetch('/api/integrations/gmail/connections', { credentials: 'same-origin' });
    const b = await r.json();
    return { activeCount: b.activeCount, card: /Not connected|No active connection token/i.test(document.body.innerText) };
  `);
  check('the Gmail card reports the real state', gmailState && gmailState.activeCount === 0 && gmailState.card === true,
    'activeCount=' + (gmailState && gmailState.activeCount));

  const tokenCreated = await evaluate(`
    const r = await fetch('/api/integrations/gmail/connect', { method: 'POST', credentials: 'same-origin' });
    const b = await r.json();
    return { status: r.status, hasToken: !!b.token };
  `);
  check('a connection token can be created', tokenCreated.status === 200 && tokenCreated.hasToken, 'status ' + tokenCreated.status);

  const revoked = await evaluate(`
    const r = await fetch('/api/integrations/gmail/revoke', { method: 'POST', credentials: 'same-origin' });
    const c = await (await fetch('/api/integrations/gmail/connections', { credentials: 'same-origin' })).json();
    return { status: r.status, activeCount: c.activeCount };
  `);
  check('the connection can be revoked', revoked.status === 200 && revoked.activeCount === 0, 'activeCount=' + revoked.activeCount);

  // --- the role gating: an analyst must not reach the administrator screens
  const analyst = await evaluate(`
    const email = 'e2e-analyst@test.local';
    const created = await fetch('/api/admin/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ name: 'E2E Analyst', email, password: 'E2eAnalystPass123', role: 'ANALYST' })
    });
    if (created.status === 409) return { email, created: false };
    const body = await created.json();
    return { email, created: created.status, body };
  `);
  check('an analyst account can be created', analyst.created === 201 || analyst.created === false, 'status ' + analyst.created);

  await clickText('button', 'Sign out');
  await sleep(2000);
  await fillByLabel('email', analyst.email);
  await fillByLabel('password', 'E2eAnalystPass123');
  await clickText('button', 'Sign in');
  await sleep(2500);
  text = await bodyText();
  check('the analyst can sign in', !/Sign in to the forensic analysis console/i.test(text));
  const analystSeesAdmin = await evaluate(SET_VALUE + ' return !!byText("button", "Admin Center");');
  check('the analyst does not see the admin centre', analystSeesAdmin === false, 'the tab is ' + (analystSeesAdmin ? 'there' : 'not there'));
  const analystAdminApi = await evaluate(`
    const r = await fetch('/api/admin/users', { credentials: 'same-origin' });
    return r.status;
  `);
  check('the analyst is refused by the administrator route', analystAdminApi === 403, 'status ' + analystAdminApi);
  const analystSeesOther = await evaluate(`
    const r = await fetch('/api/investigations', { credentials: 'same-origin' });
    const b = await r.json();
    return { status: r.status, count: (b.investigations || []).length };
  `);
  check('the analyst sees only their own investigations', analystSeesOther.status === 200 && analystSeesOther.count === 0, 'status ' + analystSeesOther.status + ' count ' + analystSeesOther.count);
  await screenshot('analyst');

  // --- signing out
  await clickText('button', 'Sign out');
  await sleep(2000);
  text = await bodyText();
  check('the sign-out works', /Sign in to the forensic analysis console/i.test(text));

  // --- the browser itself
  const consoleErrors = events
    .filter(e => e.method === 'Runtime.exceptionThrown')
    .map(e => (e.params.exceptionDetails || {}).text);
  check('the browser reported no uncaught error', consoleErrors.length === 0, consoleErrors.slice(0, 2).join(' | '));
  const external = events
    .filter(e => e.method === 'Network.requestWillBeSent')
    .map(e => e.params.request.url)
    .filter(u => u && !u.startsWith(BASE) && !u.startsWith('data:') && !u.startsWith('blob:'));
  check('no third party origin was contacted', external.length === 0, external.slice(0, 2).join(' | '));
} catch (err) {
  fail++;
  console.log('FAIL  the run was interrupted — ' + err.message);
}

console.log('\nend to end run: ' + pass + ' passed, ' + fail + ' failed');

try { ws.close(); } catch {}
child.kill();
await sleep(500);
try { rmSync(profile, { recursive: true, force: true }); } catch {}

process.exit(fail ? 1 : 0);
