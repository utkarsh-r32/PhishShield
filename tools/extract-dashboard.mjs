/*
 * Extracts the inline dashboard script from index.html into dashboard/app.jsx.
 * Run with: node tools/extract-dashboard.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const INDEX = path.join(ROOT, 'index.html');
const OUT = path.join(ROOT, 'dashboard', 'app.jsx');

const src = fs.readFileSync(INDEX, 'utf8');
const open = src.indexOf('<script type="text/babel">');
if (open === -1) {
  console.error('the inline dashboard script was not found');
  process.exit(1);
}
const bodyStart = src.indexOf('\n', open) + 1;
const close = src.indexOf('</script>', bodyStart);
if (close === -1) {
  console.error('the inline dashboard script is not closed');
  process.exit(1);
}

const body = src.slice(bodyStart, close);
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, body.replace(/\r\n/g, '\n'), 'utf8');
console.log('wrote ' + path.relative(ROOT, OUT) + ' (' + body.length + ' characters)');
