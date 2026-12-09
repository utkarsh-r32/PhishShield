'use strict';

/**
 * Dashboard syntax check.
 *
 * The dashboard is a single HTML file with an inline script. This check
 * extracts the script and parses it, so a broken dashboard fails the build
 * instead of the browser.
 *
 * Run with: node tests/check-dashboard.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const parser = require('@babel/parser');

const here = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, '..', 'index.html'), 'utf8');

const scripts = [...html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)].map(m => ({
  attrs: m[1].trim(),
  code: m[2]
}));

if (!scripts.length) {
  console.error('No script found in index.html');
  process.exit(1);
}

let checked = 0;
let failed = 0;

for (const script of scripts) {
  const code = script.code.trim();

  // Empty and external scripts are fine.
  if (!code) continue;

  // The browser only executes the inline scripts; external ones are loaded
  // from a <script src="..."> tag.
  if (/src\s*=/.test(script.attrs)) continue;

  const isBabel = /text\/babel/.test(script.attrs);

  try {
    const ast = parser.parse(code, {
      sourceType: 'script',
      plugins: ['jsx']
    });
    checked++;
    console.log(
      'script block (' + (script.attrs || 'inline') + '): ' +
      code.length + ' chars, ' +
      ast.program.body.length + ' top level statements, OK'
    );
  } catch (e) {
    failed++;
    console.error('script block FAILED: ' + e.message.split('\n').slice(0, 4).join(' | '));
  }
}

console.log('dashboard check: ' + checked + ' block(s) checked, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
