/*
 * Rebuilds the "static-site" branch from the "site/" directory.
 *
 * Render publishes the whole content of the branch of the static service,
 * not only the publish directory. The branch therefore has to contain the
 * landing page and nothing else.
 *
 *   node tools/sync-static-site-branch.mjs
 *
 * Run it whenever site/index.html or site/phishshield-logo.png change, and
 * push the result:
 *
 *   git push origin static-site
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, cpSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const BRANCH = 'static-site';
const SOURCE = path.join(ROOT, 'site');

const git = (args, cwd = ROOT) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

if (!existsSync(SOURCE)) {
  console.error('the site/ directory is missing');
  process.exit(1);
}

const work = mkdtempSync(path.join(tmpdir(), 'phishshield-static-'));
try {
  git(['worktree', 'add', '--detach', work, 'fullstack']);

  // An orphan branch: no history, no parent, only the landing page.
  git(['checkout', '--orphan', BRANCH], work);
  git(['rm', '-rf', '--ignore-unmatch', '.'], work);
  cpSync(SOURCE, path.join(work, 'site'), { recursive: true });

  git(['add', 'site'], work);
  git(['commit', '-m', 'The static landing page of PhishShield\n\nRender publishes the whole branch of the static service, so this branch\ncontains the landing page and nothing else. It is generated from site/\nwith: node tools/sync-static-site-branch.mjs'], work);

  const files = git(['ls-tree', '-r', '--name-only', BRANCH], work).trim().split('\n');
  console.log('the branch "' + BRANCH + '" now contains:');
  for (const f of files) console.log('  ' + f);

  if (files.some(f => !f.startsWith('site/'))) {
    console.error('the branch contains a file outside site/ - refusing to push');
    process.exit(1);
  }

  git(['push', '--force', 'origin', BRANCH], work);
  console.log('the branch was pushed');
} finally {
  try { git(['worktree', 'remove', '--force', work]); } catch {}
  try { rmSync(work, { recursive: true, force: true }); } catch {}
}
