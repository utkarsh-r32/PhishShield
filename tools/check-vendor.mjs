/*
 * Checks that the vendored front end libraries are the ones that were
 * downloaded and recorded in assets/vendor/SHA256SUMS.txt.
 *
 * A changed file means that the third party code that the browser executes
 * was replaced, which has to be a deliberate and reviewed act (F-16).
 *
 * Run with: node tools/check-vendor.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const VENDOR = path.join(ROOT, 'assets', 'vendor');
const SUMS = path.join(VENDOR, 'SHA256SUMS.txt');

if (!fs.existsSync(SUMS)) {
  console.error('assets/vendor/SHA256SUMS.txt is missing');
  process.exit(1);
}

const lines = fs.readFileSync(SUMS, 'utf8').split('\n').map(l => l.trim()).filter(Boolean);
let failed = 0;

for (const line of lines) {
  const match = /^([a-f0-9]{64})\s+(.+)$/.exec(line);
  if (!match) {
    failed++;
    console.error('the checksum line is not readable: ' + line);
    continue;
  }

  const [, expected, name] = match;
  const file = path.join(VENDOR, name.replace(/\//g, path.sep));

  if (!fs.existsSync(file)) {
    failed++;
    console.error('a vendored file is missing: ' + name);
    continue;
  }

  const actual = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  if (actual !== expected) {
    failed++;
    console.error('a vendored file was changed: ' + name);
  } else {
    console.log('vendor file intact: ' + name);
  }
}

console.log('vendor check: ' + lines.length + ' file(s) checked, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
