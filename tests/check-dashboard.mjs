'use strict';

/**
 * Dashboard syntax check.
 *
 * The interface is a React application. The JSX used to be an inline script
 * in index.html that Babel Standalone transpiled in the browser; it is now
 * the source file dashboard/app.jsx, which is compiled into
 * assets/dashboard.js before it is served (F-16).
 *
 * This check
 *   - parses the inline scripts that are left in index.html,
 *   - parses the JSX source,
 *   - parses the compiled file, and
 *   - checks that the compiled file is the current one, so it cannot drift
 *     away from the source.
 *
 * Run with: node tests/check-dashboard.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { buildDashboard } from '../tools/build-dashboard.mjs';

const require = createRequire(import.meta.url);
const parser = require('@babel/parser');

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..');

const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const source = fs.readFileSync(path.join(root, 'dashboard', 'app.jsx'), 'utf8');
const compiled = fs.readFileSync(path.join(root, 'assets', 'dashboard.js'), 'utf8');

let checked = 0;
let failed = 0;

function parse(label, code, sourceType, plugins) {
  try {
    const ast = parser.parse(code, { sourceType, plugins });
    checked++;
    console.log(
      label + ': ' + code.length + ' chars, ' +
      ast.program.body.length + ' top level statements, OK'
    );
    return true;
  } catch (e) {
    failed++;
    console.error(label + ' FAILED: ' + e.message.split('\n').slice(0, 4).join(' | '));
    return false;
  }
}

// 1. The inline scripts that are left in index.html.
const scripts = [...html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)].map(m => ({
  attrs: m[1].trim(),
  code: m[2]
}));

if (!scripts.length) {
  console.error('No script found in index.html');
  process.exit(1);
}

for (const script of scripts) {
  const code = script.code.trim();
  if (!code) continue;
  if (/src\s*=/.test(script.attrs)) continue;
  parse('script block (' + (script.attrs || 'inline') + ')', code, 'script', []);
}

// 2. The JSX source and the compiled file.
parse('dashboard/app.jsx', source, 'script', ['jsx']);
parse('assets/dashboard.js', compiled, 'script', []);

// 3. The compiled file must be the current compilation of the source.
try {
  const fresh = buildDashboard();

  const a = crypto.createHash('sha256').update(fresh.code).digest('hex');
  const b = crypto.createHash('sha256').update(compiled).digest('hex');

  if (a !== b) {
    failed++;
    console.error(
      'assets/dashboard.js is not the current compilation of dashboard/app.jsx. ' +
      'Run "npm run build:dashboard" and commit the result.'
    );
  } else {
    checked++;
    console.log('assets/dashboard.js is up to date, OK');
  }
} catch (e) {
  failed++;
  console.error('the dashboard could not be recompiled: ' + (e.stderr ? e.stderr.toString() : e.message));
}

// 3b. The version in the interface must be the version of the package.
const pkgVersion = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version;
if (compiled.includes(pkgVersion)) {
  checked++;
  console.log('the interface shows the package version ' + pkgVersion + ', OK');
} else {
  failed++;
  console.error('the interface does not show the package version ' + pkgVersion);
}
if (compiled.includes('__PHISHSHIELD_VERSION__')) {
  failed++;
  console.error('the version placeholder was not replaced');
}

// 4. The page must not load anything from a CDN any more.
const external = [...html.matchAll(/<(?:script|link)[^>]+(?:src|href)\s*=\s*["'](https?:\/\/[^"']+)["']/gi)]
  .map(m => m[1]);

if (external.length) {
  failed++;
  console.error('index.html still loads from a CDN: ' + external.join(', '));
} else {
  checked++;
  console.log('index.html loads no third party origin, OK');
}

// 5. Every local asset that the page refers to must exist.
const local = [...html.matchAll(/(?:src|href)\s*=\s*["'](\/assets\/[^"']+)["']/gi)].map(m => m[1]);
for (const asset of local) {
  const file = path.join(root, asset.split(/[?#]/, 1)[0].replace(/^\//, ''));
  if (!fs.existsSync(file)) {
    failed++;
    console.error('the page refers to a missing asset: ' + asset);
  } else {
    checked++;
    console.log('asset present: ' + asset);
  }
}

console.log('dashboard check: ' + checked + ' check(s) passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
