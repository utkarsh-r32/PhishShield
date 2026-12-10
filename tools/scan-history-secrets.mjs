/*
 * Scans every revision of the repository for connection strings and prints
 * only whether a credential-looking password was found - never the value.
 * Run with: node tools/scan-history-secrets.mjs
 */
import { execFileSync } from 'node:child_process';

const git = (args) => execFileSync('git', args, { cwd: 'D:/Projects/PhishShield', encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

const revisions = git(['rev-list', '--all']).trim().split('\n').filter(Boolean);
console.log('revisions in the history: ' + revisions.length);

const PLACEHOLDER = /^(password|postgres|<user>|\{\{|x{3,}|changeme|replace[^:]*|secret|test|phishshield_test|your[^:]*|\*+)$/i;
const URL = /(postgres(?:ql)?:\/\/[^\s"'`<>)]+)/gi;

let hits = 0;
let credentialHits = 0;
const filesWithCredential = new Set();

for (const rev of revisions) {
  const names = git(['ls-tree', '-r', '--name-only', rev]).split('\n').filter(Boolean);
  for (const file of names) {
    let content;
    try {
      content = git(['show', rev + ':' + file]);
    } catch { continue; }
    let m;
    URL.lastIndex = 0;
    while ((m = URL.exec(content))) {
      hits++;
      const url = m[1];
      // user:password@host
      const cred = url.match(/:\/\/([^:@/]*):([^@/]*)@/);
      if (!cred) continue;
      const pass = cred[2];
      if (!PLACEHOLDER.test(pass) && pass.length >= 8) {
        credentialHits++;
        filesWithCredential.add(rev.slice(0, 7) + ' ' + file);
      }
    }
  }
}

console.log('connection strings found in the whole history: ' + hits);
console.log('of those, with a password that is not an obvious placeholder: ' + credentialHits);
if (filesWithCredential.size) {
  console.log('locations (revision + file, the value is not printed):');
  for (const f of [...filesWithCredential].sort()) console.log('  ' + f);
} else {
  console.log('no real credential was ever committed');
}
