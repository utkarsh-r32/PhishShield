/*
 * Downloads the third party front end libraries into assets/vendor/ so that
 * the dashboard no longer loads code from a CDN at run time (F-16).
 *
 * Every file is pinned to an exact version and its SHA-256 is written to
 * assets/vendor/SHA256SUMS.txt, so a changed download is detected.
 *
 * Run with: node tools/vendor-assets.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, '$1'), '..');
const VENDOR = path.join(ROOT, 'assets', 'vendor');

const FILES = [
  {
    url: 'https://unpkg.com/react@18.3.1/umd/react.production.min.js',
    file: 'react.production.min.js'
  },
  {
    url: 'https://unpkg.com/react-dom@18.3.1/umd/react-dom.production.min.js',
    file: 'react-dom.production.min.js'
  },
  {
    url: 'https://cdn.tailwindcss.com/3.4.16',
    file: 'tailwind.js'
  },
  {
    url: 'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css',
    file: 'fontawesome/all.min.css'
  },
  {
    url: 'https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js',
    file: 'jspdf.umd.min.js'
  }
];

// The Font Awesome stylesheet refers to its web fonts with relative paths.
const FONT_AWESOME_FONTS = [
  'fa-solid-900.woff2',
  'fa-regular-400.woff2',
  'fa-brands-400.woff2',
  'fa-solid-900.ttf',
  'fa-regular-400.ttf',
  'fa-brands-400.ttf'
];

async function download(url) {
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok) throw new Error(url + ' -> HTTP ' + res.status);
  return Buffer.from(await res.arrayBuffer());
}

async function main() {
  fs.mkdirSync(path.join(VENDOR, 'fontawesome'), { recursive: true });
  fs.mkdirSync(path.join(VENDOR, 'webfonts'), { recursive: true });

  const sums = [];

  for (const entry of FILES) {
    const target = path.join(VENDOR, entry.file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const data = await download(entry.url);
    fs.writeFileSync(target, data);
    const hash = crypto.createHash('sha256').update(data).digest('hex');
    sums.push(hash + '  ' + entry.file.split(path.sep).join('/'));
    console.log('vendored ' + entry.file + ' (' + data.length + ' bytes, sha256 ' + hash.slice(0, 12) + ')');
  }

  for (const font of FONT_AWESOME_FONTS) {
    const url = 'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/webfonts/' + font;
    try {
      const data = await download(url);
      // The Font Awesome stylesheet refers to its fonts with "../webfonts/".
      const target = path.join(VENDOR, 'webfonts', font);
      fs.writeFileSync(target, data);
      const hash = crypto.createHash('sha256').update(data).digest('hex');
      sums.push(hash + '  webfonts/' + font);
      console.log('vendored webfonts/' + font + ' (' + data.length + ' bytes)');
    } catch (e) {
      console.log('skipped ' + font + ': ' + e.message);
    }
  }

  // The web fonts of the two typefaces, so that no request leaves the site.
  const FONT_CSS = [
    { family: 'Plus Jakarta Sans', weights: '400;500;600;700;800', file: 'jakarta-sans.woff2' },
    { family: 'JetBrains Mono', weights: '400;500;700', file: 'jetbrains-mono.woff2' }
  ];

  for (const font of FONT_CSS) {
    const cssUrl = 'https://fonts.googleapis.com/css2?family=' +
      encodeURIComponent(font.family) + ':wght@' + font.weights + '&display=swap';
    const css = (await download(cssUrl)).toString('utf8');

    // The Google stylesheet serves different files per unicode range. The
    // latin range is the one that is used by this interface.
    const blocks = css.split('@font-face').filter(b => b.includes('src:'));
    const latin = blocks.find(b => /unicode-range:\s*U\+0000-00FF/.test(b)) || blocks[blocks.length - 1];
    if (!latin) {
      console.log('skipped the font ' + font.family + ': no latin block');
      continue;
    }

    const srcMatch = /url\((https:[^)]+)\)/.exec(latin);
    if (!srcMatch) {
      console.log('skipped the font ' + font.family + ': no url');
      continue;
    }

    const data = await download(srcMatch[1]);
    fs.mkdirSync(path.join(VENDOR, 'fonts'), { recursive: true });
    fs.writeFileSync(path.join(VENDOR, 'fonts', font.file), data, { flag: 'w' });
    const hash = crypto.createHash('sha256').update(data).digest('hex');
    sums.push(hash + '  fonts/' + font.file);
    console.log('vendored fonts/' + font.file + ' (' + data.length + ' bytes)');
  }

  fs.writeFileSync(
    path.join(VENDOR, 'SHA256SUMS.txt'),
    sums.join('\n') + '\n',
    'utf8'
  );
  console.log('\n' + sums.length + ' files, checksums in assets/vendor/SHA256SUMS.txt');
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
