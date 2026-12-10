'use strict';

/**
 * Regression tests for the Batch A + F fixes.
 *
 * Run with: node --test tests/
 */

const test = require('node:test');
const assert = require('node:assert');
const { simpleParser } = require('mailparser');

const {
  sanitizeHeaderValue,
  buildRawEmailFromFields,
  extractHrefUrls,
  analyzeUrl,
  analyzeParsedEmail,
  classifyRisk
} = require('../lib/analysis.js');

function analyzeRaw(raw) {
  return simpleParser(Buffer.from(raw, 'utf8')).then(parsed =>
    analyzeParsedEmail(parsed, Buffer.from(raw, 'utf8'))
  );
}

function factorTitles(result) {
  return result.scoring.factors.map(f => f.title);
}

// ============================================================
// Batch A - header sanitising (F-05)
// ============================================================

test('sanitizeHeaderValue strips CRLF and control characters', () => {
  assert.equal(sanitizeHeaderValue('Subject\r\nBcc: victim@example.com'), 'Subject Bcc: victim@example.com');
  assert.equal(sanitizeHeaderValue('a\nb\rc'), 'a b c');
  assert.equal(sanitizeHeaderValue('ok'), 'ok');
  assert.ok(!sanitizeHeaderValue('x y').includes(' '));
});

test('a crafted subject cannot inject extra headers (F-05)', () => {
  const raw = buildRawEmailFromFields({
    from: 'attacker@example.com',
    to: 'victim@example.com',
    subject: 'Hello\r\nBcc: spy@example.com',
    date: 'Mon, 1 Jan 2024 00:00:00 +0000',
    body: 'body'
  });

  const headerBlock = raw.split('\r\n\r\n')[0];
  const bccLines = headerBlock.split('\r\n').filter(l => /^bcc:/i.test(l));

  assert.equal(bccLines.length, 0, 'Bcc header must not be injectable');
  assert.ok(headerBlock.includes('Subject: Hello Bcc: spy@example.com'));
});

test('a crafted From cannot inject an Authentication-Results header', () => {
  const raw = buildRawEmailFromFields({
    from: 'a@b.com\r\nAuthentication-Results: spf=pass',
    to: 'c@d.com',
    subject: 'hi',
    body: 'body'
  });

  const headerBlock = raw.split('\r\n\r\n')[0];
  const authLines = headerBlock.split('\r\n').filter(l => /^authentication-results:/i.test(l));

  assert.equal(authLines.length, 0);
});

// ============================================================
// Batch A - HTML link extraction (F-06)
// ============================================================

test('href targets are extracted from the HTML part (F-06)', () => {
  const html = '<p>Click <a href="http://phish.example/login?a=1&b=2">here</a></p>';
  const urls = extractHrefUrls(html);

  assert.equal(urls.length, 1);
  assert.equal(urls[0], 'http://phish.example/login?a=1&b=2');
});

test('URLs that only exist in the HTML part are scored (F-06)', async () => {
  const raw = [
    'From: "UR Bank" <security@ur-bank-secure-login.com>',
    'To: customer@urbank.com',
    'Subject: Verify your account',
    'Content-Type: text/html; charset="utf-8"',
    '',
    '<html><body>Please verify: <a href="http://ur-bank-verify.secure-login-check.top/authenticate">click</a></body></html>'
  ].join('\r\n');

  const result = await analyzeRaw(raw);

  assert.ok(
    result.urls.some(u => u.domain === 'ur-bank-verify.secure-login-check.top'),
    'the HTML-only link must be extracted'
  );
  assert.ok(
    factorTitles(result).includes('Phishing Keyword in Link Hostname'),
    'the HTML-only link must be scored: ' + JSON.stringify(factorTitles(result))
  );
});

// ============================================================
// Batch F - URL risk model
// ============================================================

test('suspicious top-level domains are now scored (F-22)', () => {
  const url = analyzeUrl('http://account-verify.xyz/login');

  assert.equal(url.isSuspiciousTLD, true);
  assert.equal(url.riskFlag, true);
});

test('phishing keyword hostnames are detected', () => {
  assert.ok(analyzeUrl('http://secure-login-check.top/auth').scamHostname);
  assert.ok(analyzeUrl('http://bank-verify.example.com/').scamHostname);
  assert.ok(analyzeUrl('http://account-update.example.net/').scamHostname);
});

test('legitimate brand domains are not flagged', () => {
  assert.equal(analyzeUrl('https://www.paypal.com/login').isBrandImpersonation, false);
  assert.equal(analyzeUrl('https://secure-login.paypal.com/').scamHostname, null);
  assert.equal(analyzeUrl('https://login.microsoftonline.com/x').isBrandImpersonation, false);
  assert.equal(analyzeUrl('https://www.hdfcbank.com/').isBrandImpersonation, false);
});

test('brand impersonation is detected', () => {
  assert.ok(analyzeUrl('http://paypa1.com/login').isTyposquat);
  assert.ok(analyzeUrl('http://micros0ft-support.com/').isBrandImpersonation);
  assert.ok(analyzeUrl('http://paypal.com.evil.xyz/').isBrandImpersonation);
});

test('the classic typosquat hostnames are detected', () => {
  // the six tokens of the old regex: paypa1, micros0ft, cornpany, g00gle,
  // sec-login, verify-account
  const cases = [
    ['http://paypa1-secure.xyz/track', 'paypal'],
    ['http://micros0ft-support.com/', 'microsoft'],
    ['http://g00gle-verify.net/', 'google'],
    ['http://cornpany-invoice.top/', 'company']
  ];

  for (const [url, expected] of cases) {
    const result = analyzeUrl(url);
    assert.ok(
      result.isBrandImpersonation || result.scamHostname,
      url + ' must be flagged (brand hits: ' + JSON.stringify(result.brandHits) + ')'
    );
    if (expected === 'company') {
      assert.ok(result.scamHostname, url + ' must be flagged as a generic keyword');
    } else {
      assert.ok(
        result.brandHits.some(h => h.brand.toLowerCase().includes(expected)),
        url + ' must be attributed to ' + expected + ': ' + JSON.stringify(result.brandHits)
      );
    }
  }
});

test('a brand name glued to other words is detected', () => {
  assert.ok(analyzeUrl('http://paypa1secure-login.com/').isBrandImpersonation);
  assert.ok(analyzeUrl('http://microsoftonline-fake.example/').isBrandImpersonation);
});

test('official Google infrastructure is not flagged', () => {
  assert.equal(analyzeUrl('https://googlesyndication.com/x').isBrandImpersonation, false);
  assert.equal(analyzeUrl('https://ssl.gstatic.com/x').isBrandImpersonation, false);
  assert.equal(analyzeUrl('https://googletagmanager.com/x').isBrandImpersonation, false);
});

test('URL shorteners and embedded credentials are detected', () => {
  assert.equal(analyzeUrl('http://bit.ly/xyzreset').isShortener, true);
  assert.equal(analyzeUrl('http://user:pass@evil.example/').hasCredentials, true);
});

// ============================================================
// Batch F - header mismatch and risk categories
// ============================================================

test('Reply-To mismatch no longer trusts a domain that merely contains the sender domain (F-?', async () => {
  const raw = [
    'From: "Bank" <service@bank.com>',
    'Reply-To: support@notbank.com',
    'To: customer@bank.com',
    'Subject: Hello',
    '',
    'body'
  ].join('\r\n');

  const result = await analyzeRaw(raw);

  assert.ok(
    factorTitles(result).includes('Reply-To Address Mismatch'),
    'notbank.com must not be trusted because it contains "bank.com": ' + JSON.stringify(factorTitles(result))
  );
});

test('a Reply-To on the sender domain is not a mismatch', async () => {
  const raw = [
    'From: "Bank" <service@bank.com>',
    'Reply-To: support@bank.com',
    'To: customer@bank.com',
    'Subject: Hello',
    '',
    'body'
  ].join('\r\n');

  const result = await analyzeRaw(raw);

  assert.ok(!factorTitles(result).includes('Reply-To Address Mismatch'));
});

test('risk thresholds classify obvious phishing as SUSPICIOUS or worse (F-21/F-22)', () => {
  assert.equal(classifyRisk(0), 'SAFE');
  assert.equal(classifyRisk(24), 'SAFE');
  assert.equal(classifyRisk(25), 'SUSPICIOUS');
  assert.equal(classifyRisk(50), 'HIGH RISK');
  assert.equal(classifyRisk(75), 'CRITICAL');
});

test('the reference phishing email is no longer SAFE (F-21/F-22)', async () => {
  const raw = [
    'From: "UR Bank Security" <security-alert@ur-bank-secure-login.com>',
    'To: customer@urbank.com',
    'Subject: URGENT: Verify Your UR Bank Account - Action Required',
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

  const result = await analyzeRaw(raw);

  assert.notEqual(result.scoring.riskCategory, 'SAFE', 'must not be rated SAFE: ' + JSON.stringify(result.scoring.factors));
  assert.ok(result.scoring.score >= 50, 'expected a high score, got ' + result.scoring.score);
});

test('a plain legitimate message stays SAFE', async () => {
  const raw = [
    'From: "Jane Doe" <jane@example.com>',
    'To: bob@example.com',
    'Subject: Lunch tomorrow?',
    '',
    'Hi Bob, are we still on for lunch tomorrow at the usual place?'
  ].join('\r\n');

  const result = await analyzeRaw(raw);

  assert.equal(result.scoring.riskCategory, 'SAFE');
  assert.equal(result.scoring.score, 0);
});

/*
 * The reference message that the owner uses for the live check. It is pinned
 * here, so that the expectation written in OWNER_ACTIONS.md ("100 / CRITICAL,
 * seven factors") cannot drift away from the code.
 */
test('the reference phishing message is CRITICAL with seven factors', async () => {
  const raw = [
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

  const result = await analyzeRaw(raw);
  const titles = factorTitles(result);

  assert.equal(result.scoring.score, 100, 'expected the maximum score, got ' + result.scoring.score);
  assert.equal(result.scoring.riskCategory, 'CRITICAL');
  assert.equal(titles.length, 7, 'expected seven factors, got: ' + JSON.stringify(titles));

  for (const expected of [
    'Reply-To Address Mismatch',
    'SPF Authentication Failed',
    'DKIM Signature Failed',
    'DMARC Alignment Failed',
    'Phishing Keyword in Link Hostname',
    'High-Risk Top-Level Domain',
    'Urgent & Pressure Language Triggered'
  ]) {
    assert.ok(titles.includes(expected), 'the factor "' + expected + '" is missing: ' + JSON.stringify(titles));
  }
});
