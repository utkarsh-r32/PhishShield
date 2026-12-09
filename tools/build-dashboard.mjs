/*
 * Compiles the dashboard.
 *
 * dashboard/app.jsx is turned into assets/dashboard.js and the placeholder
 * __PHISHSHIELD_VERSION__ is replaced with the version of package.json, so
 * that the interface cannot show a version that does not exist (F-13).
 *
 * Run with: npm run build:dashboard
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const babel = require('@babel/core');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE = path.join(ROOT, 'dashboard', 'app.jsx');
const TARGET = path.join(ROOT, 'assets', 'dashboard.js');

export function buildDashboard() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const version = String(pkg.version || '0.0.0');

  /*
   * The line endings are normalised before the source is compiled, so that
   * the result is the same on every platform and the compiled file can be
   * compared byte for byte in CI.
   */
  const source = fs.readFileSync(SOURCE, 'utf8').replace(/\r\n/g, '\n');

  const result = babel.transformSync(source, {
    cwd: ROOT,
    root: ROOT,
    configFile: path.join(ROOT, 'babel.config.json'),
    babelrc: false,
    filename: 'app.jsx',
    sourceType: 'script'
  });

  const code = String(result.code || '').replace(/__PHISHSHIELD_VERSION__/g, version);

  fs.mkdirSync(path.dirname(TARGET), { recursive: true });
  fs.writeFileSync(TARGET, code, 'utf8');

  return { code, version, target: TARGET };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { code, version } = buildDashboard();
  console.log('wrote assets/dashboard.js (' + code.length + ' characters, version ' + version + ')');
}
