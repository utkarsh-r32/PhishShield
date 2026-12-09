/*
 * Replaces the inline dashboard script in index.html with the compiled
 * assets/dashboard.js and removes the script block itself.
 *
 * Run with: node tools/inline-dashboard.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const INDEX = path.join(ROOT, 'index.html');

const raw = fs.readFileSync(INDEX, 'utf8');
const hadCrlf = raw.includes('\r\n');
let src = raw.replace(/\r\n/g, '\n');

const open = src.indexOf('    <script type="text/babel">');
if (open === -1) {
  console.error('the inline dashboard script was not found');
  process.exit(1);
}
const bodyStart = src.indexOf('\n', open) + 1;
const close = src.indexOf('    </script>', bodyStart);
if (close === -1) {
  console.error('the inline dashboard script is not closed');
  process.exit(1);
}

const replacement = '    <!-- The interface is compiled from dashboard/app.jsx before it is served. -->\n' +
  '    <script src="/assets/dashboard.js"></script>';

src = src.slice(0, open) + replacement + src.slice(close + '    </script>'.length);

if (hadCrlf) src = src.replace(/\n/g, '\r\n');
fs.writeFileSync(INDEX, src, 'utf8');
console.log('index.html now loads the compiled dashboard');
