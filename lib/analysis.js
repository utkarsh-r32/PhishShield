'use strict';

/**
 * PhishShield email analysis library.
 *
 * Pure functions only: no database, no HTTP server. Kept in its own module so
 * it can be unit-tested without booting the API (see tests/analysis.test.js)
 * and so it is never reachable through the static file server.
 */

const crypto = require('crypto');

// ============================================================
// Generic helpers
// ============================================================

function domainOf(value) {
  const m = String(value || '').match(/@([a-zA-Z0-9.-]+)/);
  return m ? m[1].toLowerCase().replace(/>.*$/, '') : '';
}

function isIp(domain) {
  return /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(domain);
}

/**
 * Strip characters that can break out of a header line.
 * CRLF (and the unicode line separators mail clients also honour) are replaced
 * with a space, every other control character is dropped.
 */
function sanitizeHeaderValue(value, maxLength = 512) {
  return String(value ?? '')
    .replace(/[\r\n\u0085\u2028\u2029]+/g, ' ')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim()
    .slice(0, maxLength);
}

function decodeHtmlEntities(value) {
  const amp = String.fromCharCode(38);
  const text = String(value || '');
  return text
    .split(amp + 'amp;').join(amp)
    .split(amp + '#x2f;').join('/')
    .split(amp + '#47;').join('/')
    .split(amp + 'quot;').join('"')
    .split(amp + 'apos;').join("'")
    .split(amp + '#39;').join("'")
    .split(amp + 'lt;').join('<')
    .split(amp + 'gt;').join('>');
}

/**
 * Pull link targets out of an HTML body. Mail that only carries its links in
 * the HTML part (multipart/alternative) was previously invisible to the
 * scorer because only the plain-text part was inspected.
 */
function extractHrefUrls(html) {
  const out = [];
  const re = /href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  let match;
  while ((match = re.exec(String(html || '')))) {
    const raw = decodeHtmlEntities((match[1] || match[2] || match[3] || '').trim());
    if (/^https?:\/\//i.test(raw)) out.push(raw);
  }
  return out;
}

/**
 * Rebuild a raw RFC 822 message from the field based payload the Gmail add-on
 * sends when the raw message is unavailable. Every header value is sanitised,
 * so a crafted subject/from can no longer inject extra headers (CRLF).
 */
function buildRawEmailFromFields(fields = {}) {
  const from = sanitizeHeaderValue(fields.from, 320) || 'Unknown Sender';
  const to = sanitizeHeaderValue(fields.to, 320) || 'Unknown Recipient';
  const cc = sanitizeHeaderValue(fields.cc, 320);
  const subject = sanitizeHeaderValue(fields.subject, 512) || '(No Subject)';
  const date = sanitizeHeaderValue(fields.date, 128);
  const replyTo = sanitizeHeaderValue(fields.replyTo, 320);
  const body = String(fields.body ?? '').replace(/\r\n/g, '\n');

  return [
    `From: ${from}`,
    `To: ${to}`,
    cc ? `Cc: ${cc}` : '',
    replyTo ? `Reply-To: ${replyTo}` : '',
    `Subject: ${subject}`,
    date ? `Date: ${date}` : '',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
    '',
    body
  ]
    .filter(Boolean)
    .join('\r\n');
}

// ============================================================
// URL risk model
// ============================================================

// TLDs that are overwhelmingly abused for throwaway phishing infrastructure.
const HIGH_ABUSE_TLDS = new Set([
  'xyz', 'top', 'click', 'tk', 'gq', 'ml', 'cam', 'rest', 'quest', 'cfd',
  'bond', 'monster', 'fit', 'loan', 'cyou', 'zip', 'mov', 'cfd'
]);

// TLDs that are legitimate in bulk but also heavily abused; lower weight.
const MEDIUM_ABUSE_TLDS = new Set([
  'info', 'club', 'link', 'online', 'site', 'shop', 'biz', 'work', 'live',
  'pro', 'icu', 'buzz', 'fun', 'space', 'website', 'host', 'press', 'icu'
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rb.gy', 't.ly', 'lnkd.in',
  'bl.ink', 'urlz.fr', 'qr.ae', 'v.gd', 'soo.gd', 'clck.ru', 'bc.vc', 'shorl.com',
  'prsm.tc', '1url.com', 'x.co', 'short.io', 'linktr.ee', 'ffm.to', 'anon.to',
  'shorte.st', 'mcaf.ee', 'su.pr', 'yourls.org'
]);

// Brands that are routinely impersonated, with the domains that legitimately
// belong to them. A hostname that is a subdomain of one of those domains is
// never treated as an impersonation.
const BRANDS = [
  { name: 'PayPal', token: 'paypal', domains: ['paypal.com', 'paypal.me'] },
  { name: 'Google', token: 'google', domains: ['google.com', 'googleapis.com', 'googleusercontent.com', 'googlevideo.com', 'youtube.com', 'youtu.be', 'gstatic.com', 'withgoogle.com', 'googlesyndication.com', 'googletagmanager.com', 'googletagservices.com', 'googleadservices.com', 'google-analytics.com', 'googlemail.com', 'googlezip.net', 'gvt1.com', 'gvt2.com', 'doubleclick.net', 'googledrive.com', 'blogger.com'] },
  { name: 'Gmail', token: 'gmail', domains: ['gmail.com', 'googlemail.com'] },
  { name: 'Microsoft', token: 'microsoft', domains: ['microsoft.com', 'microsoftonline.com', 'office365.com', 'sharepoint.com', 'azure.com', 'windows.com', 'xbox.com', 'bing.com'] },
  { name: 'Outlook', token: 'outlook', domains: ['outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'office.com'] },
  { name: 'Apple', token: 'apple', domains: ['apple.com', 'icloud.com', 'me.com'] },
  { name: 'Amazon', token: 'amazon', domains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.co.jp', 'amazon.fr', 'amazon.es', 'amazon.it', 'amazonaws.com'] },
  { name: 'Netflix', token: 'netflix', domains: ['netflix.com'] },
  { name: 'Facebook', token: 'facebook', domains: ['facebook.com', 'fb.com', 'fbcdn.net', 'meta.com'] },
  { name: 'Instagram', token: 'instagram', domains: ['instagram.com', 'cdninstagram.com'] },
  { name: 'WhatsApp', token: 'whatsapp', domains: ['whatsapp.com', 'whatsapp.net', 'wa.me'] },
  { name: 'LinkedIn', token: 'linkedin', domains: ['linkedin.com', 'licdn.com'] },
  { name: 'Twitter', token: 'twitter', domains: ['twitter.com', 'x.com', 'twimg.com'] },
  { name: 'TikTok', token: 'tiktok', domains: ['tiktok.com', 'tiktokcdn.com'] },
  { name: 'Spotify', token: 'spotify', domains: ['spotify.com', 'scdn.co'] },
  { name: 'Steam', token: 'steam', domains: ['steampowered.com', 'steamcommunity.com', 'valvesoftware.com'] },
  { name: 'Dropbox', token: 'dropbox', domains: ['dropbox.com', 'dropboxusercontent.com'] },
  { name: 'Adobe', token: 'adobe', domains: ['adobe.com', 'adobedash.com'] },
  { name: 'DocuSign', token: 'docusign', domains: ['docusign.com', 'docusign.net'] },
  { name: 'Zoom', token: 'zoom', domains: ['zoom.us', 'zoom.com'] },
  { name: 'Salesforce', token: 'salesforce', domains: ['salesforce.com', 'force.com'] },
  { name: 'GitHub', token: 'github', domains: ['github.com', 'githubusercontent.com', 'githubassets.com'] },
  { name: 'GitLab', token: 'gitlab', domains: ['gitlab.com'] },
  { name: 'Cloudflare', token: 'cloudflare', domains: ['cloudflare.com'] },
  { name: 'DigitalOcean', token: 'digitalocean', domains: ['digitalocean.com'] },
  { name: 'Coinbase', token: 'coinbase', domains: ['coinbase.com'] },
  { name: 'Binance', token: 'binance', domains: ['binance.com', 'binance.us'] },
  { name: 'MetaMask', token: 'metamask', domains: ['metamask.io'] },
  { name: 'Ledger', token: 'ledger', domains: ['ledger.com', 'ledger.com'] },
  { name: 'Trezor', token: 'trezor', domains: ['trezor.io'] },
  { name: 'Revolut', token: 'revolut', domains: ['revolut.com'] },
  { name: 'Wise', token: 'wise', domains: ['wise.com'] },
  { name: 'Western Union', token: 'westernunion', domains: ['westernunion.com', 'westernunion.ca'] },
  { name: 'MoneyGram', token: 'moneygram', domains: ['moneygram.com'] },
  { name: 'DHL', token: 'dhl', domains: ['dhl.com', 'dhl.de'] },
  { name: 'FedEx', token: 'fedex', domains: ['fedex.com'] },
  { name: 'USPS', token: 'usps', domains: ['usps.com'] },
  { name: 'UPS', token: 'ups', domains: ['ups.com'] },
  { name: 'Wells Fargo', token: 'wellsfargo', domains: ['wellsfargo.com'] },
  { name: 'Bank of America', token: 'bankofamerica', domains: ['bankofamerica.com'] },
  { name: 'Chase', token: 'chase', domains: ['chase.com'] },
  { name: 'Citibank', token: 'citibank', domains: ['citibank.com'] },
  { name: 'HSBC', token: 'hsbc', domains: ['hsbc.com', 'hsbc.co.uk'] },
  { name: 'Barclays', token: 'barclays', domains: ['barclays.com', 'barclays.co.uk'] },
  { name: 'Santander', token: 'santander', domains: ['santander.com', 'santander.co.uk'] },
  { name: 'State Bank of India', token: 'sbi', domains: ['sbi.co.in', 'sbionline.com'] },
  { name: 'HDFC Bank', token: 'hdfc', domains: ['hdfcbank.com'] },
  { name: 'ICICI Bank', token: 'icici', domains: ['icicibank.com', 'icici.com'] },
  { name: 'Axis Bank', token: 'axisbank', domains: ['axisbank.com'] },
  { name: 'Yes Bank', token: 'yesbank', domains: ['yesbank.com'] },
  { name: 'Kotak', token: 'kotak', domains: ['kotak.com'] },
  { name: 'Paytm', token: 'paytm', domains: ['paytm.com'] },
  { name: 'PhonePe', token: 'phonepe', domains: ['phonepe.com'] },
  { name: 'Airbnb', token: 'airbnb', domains: ['airbnb.com'] },
  { name: 'Uber', token: 'uber', domains: ['uber.com'] },
  { name: 'Lyft', token: 'lyft', domains: ['lyft.com'] },
  { name: 'Expedia', token: 'expedia', domains: ['expedia.com'] },
  { name: 'Booking.com', token: 'booking', domains: ['booking.com'] },
  { name: 'Marriott', token: 'marriott', domains: ['marriott.com'] },
  { name: 'Hilton', token: 'hilton', domains: ['hilton.com'] },
  { name: 'Nike', token: 'nike', domains: ['nike.com'] },
  { name: 'Adidas', token: 'adidas', domains: ['adidas.com'] },
  { name: 'Starbucks', token: 'starbucks', domains: ['starbucks.com'] },
  { name: "McDonald's", token: 'mcdonalds', domains: ['mcdonalds.com'] },
  { name: 'Walmart', token: 'walmart', domains: ['walmart.com'] },
  { name: 'eBay', token: 'ebay', domains: ['ebay.com', 'ebay.co.uk'] },
  { name: 'Etsy', token: 'etsy', domains: ['etsy.com'] },
  { name: 'Alibaba', token: 'alibaba', domains: ['alibaba.com'] },
  { name: 'AliExpress', token: 'aliexpress', domains: ['aliexpress.com'] },
  { name: 'Tesla', token: 'tesla', domains: ['tesla.com'] },
  { name: 'Samsung', token: 'samsung', domains: ['samsung.com'] },
  { name: 'Sony', token: 'sony', domains: ['sony.com'] },
  { name: 'NVIDIA', token: 'nvidia', domains: ['nvidia.com'] },
  { name: 'Intel', token: 'intel', domains: ['intel.com'] },
  { name: 'AMD', token: 'amd', domains: ['amd.com'] },
  { name: 'Lenovo', token: 'lenovo', domains: ['lenovo.com'] },
  { name: 'Dell', token: 'dell', domains: ['dell.com'] },
  { name: 'Oracle', token: 'oracle', domains: ['oracle.com'] },
  { name: 'Atlassian', token: 'atlassian', domains: ['atlassian.com'] },
  { name: 'Twilio', token: 'twilio', domains: ['twilio.com'] },
  { name: 'SendGrid', token: 'sendgrid', domains: ['sendgrid.com'] },
  { name: 'Mailchimp', token: 'mailchimp', domains: ['mailchimp.com'] },
  { name: 'HubSpot', token: 'hubspot', domains: ['hubspot.com'] },
  { name: 'Stripe', token: 'stripe', domains: ['stripe.com'] },
  { name: 'Square', token: 'square', domains: ['squareup.com', 'square.com'] },
  { name: 'Yahoo', token: 'yahoo', domains: ['yahoo.com', 'yahoo.co.jp'] },
  { name: 'Proton', token: 'proton', domains: ['proton.me', 'protonmail.com', 'proton.ch'] },
  { name: 'Dropbox Sign', token: 'dropboxsign', domains: ['dropbox.com'] },
  { name: '1Password', token: 'password', domains: ['1password.com', 'lastpass.com', 'bitwarden.com', 'dashlane.com'] },
  { name: 'NordVPN', token: 'nordvpn', domains: ['nordvpn.com'] },
  { name: 'ExpressVPN', token: 'expressvpn', domains: ['expressvpn.com'] },
  { name: 'Canva', token: 'canva', domains: ['canva.com'] },
  { name: 'Notion', token: 'notion', domains: ['notion.so', 'notion.com'] },
  { name: 'Slack', token: 'slack', domains: ['slack.com'] },
  { name: 'Discord', token: 'discord', domains: ['discord.com', 'discord.gg', 'discordapp.com'] },
  { name: 'Telegram', token: 'telegram', domains: ['telegram.org', 't.me', 'telegram.me'] },
  { name: 'Signal', token: 'signal', domains: ['signal.org'] },
  { name: 'OpenAI', token: 'openai', domains: ['openai.com', 'chatgpt.com'] },
  { name: 'Anthropic', token: 'anthropic', domains: ['anthropic.com', 'claude.ai'] },
  { name: 'Hugging Face', token: 'huggingface', domains: ['huggingface.co'] },
  { name: 'Replit', token: 'replit', domains: ['replit.com', 'repl.co'] },
  { name: 'CodePen', token: 'codepen', domains: ['codepen.io'] },
  { name: 'Stack Overflow', token: 'stackoverflow', domains: ['stackoverflow.com'] },
  { name: 'npm', token: 'npmjs', domains: ['npmjs.com'] },
  { name: 'Docker', token: 'docker', domains: ['docker.com', 'docker.io'] },
  { name: 'JetBrains', token: 'jetbrains', domains: ['jetbrains.com'] },
  { name: 'GoDaddy', token: 'godaddy', domains: ['godaddy.com'] },
  { name: 'Namecheap', token: 'namecheap', domains: ['namecheap.com'] },
  { name: 'Hostinger', token: 'hostinger', domains: ['hostinger.com'] },
  { name: 'Bluehost', token: 'bluehost', domains: ['bluehost.com'] },
  { name: 'Netlify', token: 'netlify', domains: ['netlify.com', 'netlify.app'] },
  { name: 'Vercel', token: 'vercel', domains: ['vercel.com', 'vercel.app'] },
  { name: 'Render', token: 'render', domains: ['render.com'] },
  { name: 'Supabase', token: 'supabase', domains: ['supabase.com', 'supabase.co'] },
  { name: 'MongoDB', token: 'mongodb', domains: ['mongodb.com'] },
  { name: 'Grafana', token: 'grafana', domains: ['grafana.com'] },
  { name: 'Datadog', token: 'datadog', domains: ['datadoghq.com'] },
  { name: 'Sentry', token: 'sentry', domains: ['sentry.io'] },
  { name: 'PagerDuty', token: 'pagerduty', domains: ['pagerduty.com'] },
  { name: 'Mozilla', token: 'mozilla', domains: ['mozilla.org', 'mozilla.com'] },
  { name: 'Brave', token: 'brave', domains: ['brave.com'] },
  { name: 'Opera', token: 'opera', domains: ['opera.com'] }
];

/**
 * Hostname patterns that are used almost exclusively by credential-harvesting
 * pages ("secure-login", "account-verify", ...). They are only applied to
 * domains that do not belong to a known brand.
 */
const SCAM_HOST_PATTERNS = [
  { re: /(secure|sec)[-.]?(login|logon|account|web|signin|bank|pay|payment|session)/i, label: 'secure-login style hostname' },
  { re: /(login|logon|signin|account|bank|pay|payment)[-.]?(verify|verification|verified|update|confirm|confirmation|secure|alert|access|session|recovery)/i, label: 'credential-verification style hostname' },
  { re: /(password|passwd|credential)[-.]?(reset|recovery|verify|verification|update|confirm)/i, label: 'password-reset style hostname' },
  { re: /(wallet|mail|invoice|order|refund)[-.]?(recovery|reset|restore|verify|verification|update|confirm)/i, label: 'payment-recovery style hostname' },
  { re: /webscrapping/i, label: 'webscrapping hostname' },
  { re: /(security|alert|notice)[-.]?(center|centre|alert|update|verify|support|desk)/i, label: 'security-alert style hostname' },
  { re: /billing[-.]?(update|verify|confirm|support|centre|center)/i, label: 'billing style hostname' },
  { re: /(support|help|service)[-.]?(desk|center|centre)[-.]?(verify|update|confirm|support)/i, label: 'support-desk style hostname' }
];

/*
 * Generic words that credential-harvesting pages put into their hostname.
 * They are matched with the same lookalike rules as the brand names.
 */
const GENERIC_HOST_KEYWORDS = [
  'company', 'corporate', 'university', 'government'
];

// Second level domains that are commonly used with a country code TLD.
const MULTI_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'com.au', 'net.au',
  'org.au', 'co.in', 'net.in', 'org.in', 'co.jp', 'ne.jp', 'or.jp', 'com.br',
  'com.mx', 'com.ar', 'com.co', 'com.tr', 'com.cn', 'com.tw', 'com.hk', 'com.sg',
  'com.my', 'com.ph', 'com.vn', 'co.za', 'co.kr', 'co.nz', 'co.il', 'com.ua',
  'com.pl', 'com.es', 'com.pt', 'com.ru', 'com.sa', 'com.eg', 'com.ng'
]);

/**
 * Characters that are routinely swapped for a letter in a brand name.
 *
 * "1" stands for both "l" and "i" ("paypa1", "m1crosoft"), so the comparison
 * below treats the two as equivalent instead of folding the label once.
 */
const LEET_EQUIVALENTS = {
  '0': ['o', 'q'],
  '1': ['i', 'l'],
  '3': ['e'],
  '4': ['a'],
  '5': ['s'],
  '6': ['g', 'b'],
  '7': ['t', 'l'],
  '8': ['b'],
  '9': ['g', 'q'],
  '$': ['s'],
  '@': ['a'],
  '!': ['i', 'l'],
  '|': ['l', 'i'],
  '+': ['t'],
  '*': ['x']
};

const LEET_MAP = {
  '0': 'o', '3': 'e', '5': 's', '8': 'b', '9': 'g',
  '@': 'a', '$': 's', '!': 'i', '|': 'l'
};

/**
 * True when two characters are the same letter, or a common lookalike pair.
 */
function charsEquivalent(a, b) {
  if (a === b) return true;
  const la = String(a).toLowerCase();
  const lb = String(b).toLowerCase();
  if (la === lb) return true;
  const forward = LEET_EQUIVALENTS[la];
  if (forward && forward.includes(lb)) return true;
  const backward = LEET_EQUIVALENTS[lb];
  if (backward && backward.includes(la)) return true;
  return false;
}

/**
 * Lower-case a hostname label and fold the character substitutions that have a
 * single obvious replacement, so that "p@ypal" and "g00gle" collapse.
 */
function normalizeLabel(label) {
  return String(label || '')
    .toLowerCase()
    .split('')
    .map(ch => (LEET_MAP[ch] || ch))
    .join('')
    .replace(/[^a-z0-9]/g, '');
}

/**
 * Levenshtein distance that treats lookalike characters as equal, so
 * "paypa1" is at distance 0 from "paypal" and "micros0ft" from "microsoft".
 */
function editDistance(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      row[j] = Math.min(
        prev[j] + 1,
        row[j - 1] + 1,
        prev[j - 1] + (charsEquivalent(a[i - 1], b[j - 1]) ? 0 : 1)
      );
    }
    prev = row;
  }
  return prev[b.length];
}

/**
 * Split a hostname label into the words it is built from:
 * "paypa1-secure" -> ["paypa1", "secure"].
 */
function splitLabel(label) {
  return String(label || '')
    .toLowerCase()
    .split(/[-_.]+/)
    .map(part => part.trim())
    .filter(Boolean);
}

/**
 * Best effort registrable domain ("example.co.uk" instead of "co.uk").
 */
function registrableDomain(host) {
  const labels = String(host || '').split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  if (MULTI_LEVEL_SUFFIXES.has(lastTwo)) return labels.slice(-3).join('.');
  return lastTwo;
}

function isOfficialHost(host, domains) {
  const h = String(host || '').toLowerCase();
  return domains.some(d => h === d || h.endsWith('.' + d));
}

/**
 * Look for brand impersonation in a hostname.
 *
 * A hostname is flagged when it contains a brand token that is not part of the
 * brand's official domain, either literally ("paypal-secure.com"),
 * after leet-folding ("paypa1.com") or within a small edit distance
 * ("paypall.com", "micosoft.com").
 */
/**
 * How many characters may differ between a word and a brand token.
 *
 * Short tokens need an exact (lookalike aware) match: "mail" is not "gmail"
 * and "ups" is not "usps". Longer tokens tolerate one typo, and the longest
 * ones two.
 */
function tokenDistanceLimit(token) {
  if (token.length >= 9) return 2;
  if (token.length >= 6) return 1;
  return 0;
}

/**
 * Compare one word of a hostname with a brand token.
 *
 * Returns "brand-keyword" for an exact match and "typosquat" for a
 * lookalike, or null when the word is unrelated to the brand.
 */
function matchBrandToken(word, token) {
  const normalized = normalizeLabel(word);
  if (normalized.length < 4 || token.length < 3) return null;

  if (normalized === token) return 'brand-keyword';

  const limit = tokenDistanceLimit(token);

  /*
   * A lookalike of the same length: "paypa1" for "paypal", "micros0ft" for
   * "microsoft". The comparison is lookalike aware, so the distance is 0.
   */
  if (
    normalized.length === token.length &&
    editDistance(normalized, token) <= limit
  ) {
    return 'typosquat';
  }

  /*
   * A typo of a longer name: "microsfot" for "microsoft".
   */
  if (
    Math.abs(normalized.length - token.length) <= limit &&
    editDistance(normalized, token) <= limit
  ) {
    return 'typosquat';
  }

  /*
   * A brand name glued to other words: "paypa1secure". Only an exact
   * lookalike prefix counts here, otherwise "stackoverflow" would match
   * "slack" and "wellsfargo" would match "dell".
   */
  if (normalized.length > token.length) {
    const head = normalized.slice(0, token.length);
    if (editDistance(head, token) === 0) return 'typosquat';
  }

  return null;
}

/**
 * A generic keyword only counts when it is misspelled.
 *
 * "company" in a hostname is normal ("acmecompany.example"), but "cornpany"
 * is a deliberate imitation of it.
 */
function matchMisspelledKeyword(word, keyword) {
  const normalized = normalizeLabel(word);
  if (normalized.length < 4) return false;

  const limit = keyword.length >= 6 ? 2 : 1;
  const distance = editDistance(normalized, keyword);

  if (distance === 0) return false;
  if (distance > limit) return false;

  return Math.abs(normalized.length - keyword.length) <= limit;
}

function detectBrandImpersonation(host) {
  const h = String(host || '').toLowerCase();
  const labels = h.split('.').filter(Boolean);
  const hits = [];

  for (const brand of BRANDS) {
    if (isOfficialHost(h, brand.domains)) continue;

    for (let i = 0; i < labels.length - 1; i++) {
      const label = labels[i];
      if (!label) continue;

      /*
       * Every word of the label is checked on its own, so that
       * "paypa1-secure" is compared as "paypa1" and "secure".
       */
      for (const word of splitLabel(label)) {
        const kind = matchBrandToken(word, brand.token);
        if (kind) {
          hits.push({ brand: brand.name, label, kind });
        }
      }
    }
  }

  return hits;
}

/**
 * Detect the throwaway-phishing hostname patterns, but never on a domain that
 * belongs to a known brand ("secure-login.paypal.com" is legitimate).
 */
function detectScamHostname(host) {
  const h = String(host || '').toLowerCase();
  const registrable = registrableDomain(h);
  const trusted = BRANDS.some(brand => brand.domains.includes(registrable));
  if (trusted) return null;

  for (const pattern of SCAM_HOST_PATTERNS) {
    if (pattern.re.test(h)) return pattern.label;
  }

  /*
   * Generic words that a credential-harvesting page likes to put into its
   * hostname. They are matched with the same lookalike rules as the brand
   * names, so "cornpany" and "c0mpany" are caught as well.
   */
  const labels = h.split('.').filter(Boolean);
  for (let i = 0; i < labels.length - 1; i++) {
    for (const word of splitLabel(labels[i])) {
      for (const keyword of GENERIC_HOST_KEYWORDS) {
        if (matchMisspelledKeyword(word, keyword)) {
          return 'generic keyword in link hostname';
        }
      }
    }
  }

  return null;
}

/**
 * Full risk assessment of a single URL.
 */
function analyzeUrl(url) {
  let domain = '';
  let hasCredentials = false;
  try {
    const parsed = new URL(url);
    domain = parsed.hostname.toLowerCase();
    hasCredentials = !!(parsed.username || parsed.password);
  } catch {
    domain = 'invalid-url';
  }

  const tld = domain.split('.').pop() || '';
  const isIP = isIp(domain);
  const brandHits = isIP ? [] : detectBrandImpersonation(domain);
  const scamHostname = isIP ? null : detectScamHostname(domain);
  const tldSeverity = HIGH_ABUSE_TLDS.has(tld) ? 'high' : MEDIUM_ABUSE_TLDS.has(tld) ? 'medium' : null;
  const isShortener = URL_SHORTENERS.has(domain) || URL_SHORTENERS.has(registrableDomain(domain));

  return {
    url,
    domain,
    isIP,
    isTyposquat: brandHits.some(h => h.kind === 'typosquat'),
    isBrandImpersonation: brandHits.length > 0,
    brandHits,
    scamHostname,
    isSuspiciousTLD: tldSeverity !== null,
    tldSeverity,
    isShortener,
    hasCredentials,
    riskFlag: isIP || brandHits.length > 0 || tldSeverity !== null || isShortener || hasCredentials || !!scamHostname
  };
}

// ============================================================
// Scoring
// ============================================================

const URGENT_PATTERNS = [
  { re: /\burgent(?:ly)?\b/i, label: 'urgent' },
  { re: /\bsuspend(?:ed|s|ing)?\b/i, label: 'suspended' },
  { re: /\bimmediately\b/i, label: 'immediately' },
  { re: /\b(?:within|in)\s+24\s+hours?\b/i, label: '24 hours' },
  { re: /\baction\s+required\b/i, label: 'action required' },
  { re: /\bunauthori[sz]ed\b/i, label: 'unauthorized' },
  { re: /\bwire\s+transfer\b/i, label: 'wire transfer' },
  { re: /\bgift\s+cards?\b/i, label: 'gift card' },
  { re: /\bverif(?:y|ication\s+of)\s+(?:your\s+)?account\b/i, label: 'verify account' },
  { re: /\b(?:account|card|wallet)\s+(?:has\s+been\s+|is\s+|was\s+)?frozen\b/i, label: 'frozen' },
  { re: /\bfailed\s+login\b/i, label: 'login attempt' },
  { re: /\bunusual\s+activity\b/i, label: 'unusual activity' },
  { re: /\bfailure\s+to\s+comply\b/i, label: 'failure to comply' },
  { re: /\bfinal\s+notice\b/i, label: 'final notice' },
  { re: /\bpassword\s+expires?\b/i, label: 'password expires' },
  { re: /\bverify\s+your\s+identity\b/i, label: 'verify identity' }
];

const DANGEROUS_EXTENSIONS = [
  'exe', 'scr', 'vbs', 'js', 'jse', 'bat', 'cmd', 'ps1', 'psm1', 'jar',
  'iso', 'img', 'xlsm', 'xlsb', 'dll', 'com', 'msi', 'hta', 'cpl', 'msc',
  'reg', 'lnk', 'pif', 'scf', 'wsf', 'wsh'
];

const RISK_THRESHOLDS = { critical: 75, high: 50, suspicious: 25 };

function classifyRisk(score) {
  if (score >= RISK_THRESHOLDS.critical) return 'CRITICAL';
  if (score >= RISK_THRESHOLDS.high) return 'HIGH RISK';
  if (score >= RISK_THRESHOLDS.suspicious) return 'SUSPICIOUS';
  return 'SAFE';
}

/**
 * Analyse a parsed email.
 *
 * @param {object} parsed  mailparser result
 * @param {Buffer} rawBuffer original message bytes (for size reporting)
 */
function analyzeParsedEmail(parsed, rawBuffer) {
  const headers = {};
  for (const [key, value] of parsed.headers.entries()) {
    headers[key.toLowerCase()] = typeof value === 'string' ? value : JSON.stringify(value);
  }

  const from = parsed.from?.text || headers.from || 'Unknown Sender';
  const to = parsed.to?.text || headers.to || 'Unknown Recipient';
  const cc = parsed.cc?.text || headers.cc || 'None';
  const subject = parsed.subject || headers.subject || '(No Subject)';
  const date = parsed.date?.toISOString?.() || headers.date || 'Unknown Date';
  const replyTo = parsed.replyTo?.text || headers['reply-to'] || 'Not specified';
  const returnPath = headers['return-path'] || 'Not specified';
  const messageId = parsed.messageId || headers['message-id'] || 'Not specified';
  const authResults = headers['authentication-results'] || headers['received-spf'] || '';

  const fromDomain = domainOf(from);
  const returnPathDomain = domainOf(returnPath);
  const replyToDomain = domainOf(replyTo);
  const authLower = authResults.toLowerCase();

  const spfStatus = authLower.includes('spf=pass') ? 'PASS' : authLower.includes('spf=fail') ? 'FAIL' : authLower.includes('spf=softfail') ? 'SOFTFAIL' : 'UNKNOWN';
  const dkimStatus = authLower.includes('dkim=pass') ? 'PASS' : authLower.includes('dkim=fail') ? 'FAIL' : 'UNKNOWN';
  const dmarcStatus = authLower.includes('dmarc=pass') ? 'PASS' : authLower.includes('dmarc=fail') ? 'FAIL' : 'UNKNOWN';

  // ---- body / URL extraction -------------------------------------------
  const textPart = String(parsed.text || '');
  const htmlPart = String(parsed.html || '');
  const hrefUrls = extractHrefUrls(htmlPart);
  const bodySource = textPart || htmlPart.replace(/<[^>]+>/g, ' ');
  const cleanText = bodySource.replace(/<[^>]+>/g, ' ');

  const rawUrls = [
    ...(cleanText.match(/https?:\/\/[^\s<>"'\)]+/g) || []),
    ...hrefUrls
  ];
  const urls = Array.from(new Set(rawUrls.map(u => u.replace(/[.,;:]+$/, '')))).map(analyzeUrl);

  const attachments = (parsed.attachments || []).map(att => {
    const buffer = Buffer.isBuffer(att.content) ? att.content : Buffer.from(att.content || '');
    const extension = require('path').extname(att.filename || '').replace('.', '').toLowerCase();
    const dangerous = DANGEROUS_EXTENSIONS.includes(extension);
    return {
      name: att.filename || 'unnamed',
      extension,
      size: (buffer.length / 1024).toFixed(1) + ' KB',
      isExecutable: dangerous,
      sha256: crypto.createHash('sha256').update(buffer).digest('hex'),
      sha1: crypto.createHash('sha1').update(buffer).digest('hex'),
      md5: crypto.createHash('md5').update(buffer).digest('hex'),
      contentType: att.contentType || 'application/octet-stream'
    };
  });

  const detectedKeywords = URGENT_PATTERNS
    .filter(pattern => pattern.re.test(cleanText))
    .map(pattern => pattern.label);

  // ---- factors ----------------------------------------------------------
  let score = 0;
  const factors = [];
  const add = (points, category, title, desc) => {
    score += points;
    factors.push({ points, category, title, desc });
  };

  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain) {
    add(20, 'Header Mismatch', 'From & Return-Path Domain Mismatch', 'The visible sender domain "' + fromDomain + '" differs from the Return-Path domain "' + returnPathDomain + '".');
  }

  if (
    fromDomain &&
    replyToDomain &&
    replyToDomain !== 'not specified' &&
    replyToDomain !== fromDomain &&
    !replyToDomain.endsWith('.' + fromDomain)
  ) {
    add(15, 'Header Mismatch', 'Reply-To Address Mismatch', 'Replies go to "' + replyToDomain + '", which differs from the displayed sender domain.');
  }

  if (spfStatus === 'FAIL') add(20, 'Authentication', 'SPF Authentication Failed', 'The Authentication-Results header reports SPF failure.');
  else if (spfStatus === 'SOFTFAIL') add(10, 'Authentication', 'SPF SoftFail', 'The Authentication-Results header reports SPF softfail.');
  if (dkimStatus === 'FAIL') add(15, 'Authentication', 'DKIM Signature Failed', 'The Authentication-Results header reports DKIM failure.');
  if (dmarcStatus === 'FAIL') add(20, 'Authentication', 'DMARC Alignment Failed', 'The Authentication-Results header reports DMARC failure.');

  const impersonated = urls.filter(u => u.isBrandImpersonation || u.isTyposquat);
  if (impersonated.length) {
    const detail = impersonated
      .map(u => u.domain + (u.brandHits.length ? ' (mimics ' + u.brandHits.map(h => h.brand).join(', ') + ')' : ''))
      .join(', ');
    add(25, 'Suspicious Links', 'Typosquatted / Brand Impersonation Domain', 'Detected lookalike domain(s): ' + detail + '.');
  }

  const scamHosts = urls.filter(u => u.scamHostname);
  if (scamHosts.length) {
    add(25, 'Suspicious Links', 'Phishing Keyword in Link Hostname', 'Link hostname(s) look like credential-harvesting infrastructure: ' + scamHosts.map(u => u.domain).join(', ') + '.');
  }

  const ips = urls.filter(u => u.isIP);
  if (ips.length) add(20, 'Suspicious Links', 'Raw IP Address Hyperlink', 'Detected direct IP hyperlink(s): ' + ips.map(u => u.domain).join(', ') + '.');

  const highTld = urls.filter(u => u.tldSeverity === 'high');
  if (highTld.length) add(15, 'Suspicious Links', 'High-Risk Top-Level Domain', 'Link(s) hosted on a top-level domain that is overwhelmingly abused for phishing: ' + highTld.map(u => u.domain).join(', ') + '.');

  const mediumTld = urls.filter(u => u.tldSeverity === 'medium');
  if (mediumTld.length) add(8, 'Suspicious Links', 'Abused Top-Level Domain', 'Link(s) hosted on a top-level domain that is frequently abused: ' + mediumTld.map(u => u.domain).join(', ') + '.');

  const shorteners = urls.filter(u => u.isShortener);
  if (shorteners.length) add(10, 'Suspicious Links', 'URL Shortener Link', 'Link(s) go through a URL shortener, hiding the real destination: ' + shorteners.map(u => u.domain).join(', ') + '.');

  const credentialUrls = urls.filter(u => u.hasCredentials);
  if (credentialUrls.length) add(20, 'Suspicious Links', 'Embedded Credentials in URL', 'Link(s) embed user credentials in the URL: ' + credentialUrls.map(u => u.domain).join(', ') + '.');

  if (detectedKeywords.length) {
    add(Math.min(20, detectedKeywords.length * 5), 'Content Analysis', 'Urgent & Pressure Language Triggered', 'Found social-engineering indicators: ' + detectedKeywords.join(', ') + '.');
  }

  const dangerous = attachments.filter(a => a.isExecutable);
  if (dangerous.length) add(30, 'Attachments', 'Potentially Harmful Attachment Extension', 'High-risk attachment(s): ' + dangerous.map(a => a.name).join(', ') + '.');

  const finalScore = Math.min(100, Math.max(0, score));
  const riskCategory = classifyRisk(finalScore);

  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    filename: null,
    headers: { from, to, cc, subject, date, replyTo, returnPath, messageId, authResults },
    auth: { spfStatus, dkimStatus, dmarcStatus, fromDomain, returnPathDomain, replyToDomain },
    content: { cleanText: cleanText.slice(0, 50000) },
    urls,
    attachments,
    scoring: { score: finalScore, riskCategory, factors },
    rawSize: rawBuffer ? rawBuffer.length : 0
  };
}

module.exports = {
  domainOf,
  isIp,
  sanitizeHeaderValue,
  decodeHtmlEntities,
  extractHrefUrls,
  buildRawEmailFromFields,
  normalizeLabel,
  editDistance,
  charsEquivalent,
  splitLabel,
  matchBrandToken,
  matchMisspelledKeyword,
  tokenDistanceLimit,
  registrableDomain,
  detectBrandImpersonation,
  detectScamHostname,
  analyzeUrl,
  analyzeParsedEmail,
  classifyRisk,
  RISK_THRESHOLDS,
  BRANDS,
  URGENT_PATTERNS,
  DANGEROUS_EXTENSIONS
};
