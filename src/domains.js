'use strict';
/**
 * domains.js — domain verification against a user-editable allowlist.
 *
 * Rules:
 *   - Exact allowlist match only. Unknown domains are NOT allowed by
 *     default (decision 'unknown'); the user must explicitly approve them.
 *   - Look-alikes are BLOCKED (decision 'blocked'): punycode / homoglyph
 *     confusables, Levenshtein-similar names, subdomain tricks
 *     (app.doppler.finance.evil.com), TLD swaps (app.uniswap.com),
 *     hyphen/dot variants (doppler-finance.com).
 *   - A subdomain of an allowlisted domain (sub.app.uniswap.org) is NOT
 *     automatically allowed — it is 'unknown' with a warning, because the
 *     user allowlisted the exact host, not the whole zone.
 *
 * The allowlist lives in config/allowlist.json and is user-editable.
 * This module never fetches anything over the network.
 */

const fs = require('node:fs');
const path = require('node:path');
const { domainToUnicode, domainToASCII } = require('node:url');

const DEFAULT_ALLOWLIST_PATH = path.join(__dirname, '..', 'config', 'allowlist.json');

// Cyrillic / Greek / other confusables that look like Latin letters.
const CONFUSABLES = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0445': 'x', '\u0443': 'y', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
  '\u043a': 'k', '\u043c': 'm', '\u043d': 'h', '\u0442': 't', '\u0432': 'b',
  '\u0433': 'r', '\u0437': '3', '\u043d': 'h', '\u03b1': 'a', '\u03bf': 'o',
  '\u03c1': 'p', '\u03c5': 'u', '\u03bd': 'v', '\u03ba': 'k', '\u03bc': 'u',
  '\u0454': 'e', '\u0458': 'j', '\u0501': 'd', '\u0261': 'g', '\u0131': 'i',
  '\u0269': 'i', '\u028f': 'y', '\u028c': 'v', '\u0251': 'a', '\u0259': 'e',
  '\u0254': 'o', '\u0279': 'r', '\u028f': 'y',
};

const GENERIC_LABELS = new Set(['app', 'www', 'faucet', 'testnet', 'sepolia', 'sepolia-faucet', 'api', 'docs']);

/** Fold confusable characters to their Latin look-alikes. */
function confusableFold(hostname) {
  return hostname.normalize('NFKC').split('').map((ch) => CONFUSABLES[ch] || ch).join('');
}

/** Classic Levenshtein distance (small strings only — hostnames). */
function levenshtein(a, b) {
  if (a === b) return 0;
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  let cur = new Array(n + 1);
  for (let i = 1; i <= m; i++) {
    cur[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
    }
    [prev, cur] = [cur, prev];
  }
  return prev[n];
}

function loadAllowlist(filePath = DEFAULT_ALLOWLIST_PATH) {
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const domains = (raw.domains || []).map((d) => String(d).toLowerCase().replace(/\.$/, ''));
  return { domains, note: raw.note || '', path: filePath };
}

let _cached = null;
function getAllowlist() {
  if (!_cached) _cached = loadAllowlist();
  return _cached;
}

/** Brand labels of an allowlisted domain: long, non-generic labels. */
function _brandLabels(domain) {
  return domain.split('.').filter((l) => l.length >= 4 && !GENERIC_LABELS.has(l));
}

/**
 * checkDomain(url) -> { allowed, decision, reason, hostname, warnings, matchedAllowlist }
 * decision: 'allowed' | 'blocked' | 'unknown'
 */
function checkDomain(input, allowlist) {
  const list = allowlist || getAllowlist();
  const domains = list.domains || [];
  const warnings = [];
  let hostname = '';

  let parsed;
  try {
    const withScheme = /:\/\//.test(input) ? input : `https://${input}`;
    parsed = new URL(withScheme);
  } catch {
    return { allowed: false, decision: 'blocked', reason: 'invalid-url', hostname: '', warnings: ['unparseable-url'] };
  }
  hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    return { allowed: false, decision: 'blocked', reason: 'invalid-url', hostname: '', warnings: ['empty-hostname'] };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { allowed: false, decision: 'blocked', reason: 'unsupported-scheme', hostname, warnings: [`scheme-${parsed.protocol}`] };
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname) || hostname === 'localhost' || hostname.endsWith('.localhost')) {
    return { allowed: false, decision: 'unknown', reason: 'ip-or-localhost', hostname, warnings: ['ip-or-localhost-not-on-allowlist'] };
  }

  const isPunycode = hostname.includes('xn--');
  let unicodeForm = hostname;
  try { unicodeForm = domainToUnicode(hostname); } catch { /* keep raw */ }
  if (isPunycode) warnings.push('punycode-hostname');
  if (/[^\x00-\x7F]/.test(hostname) || /[^\x00-\x7F]/.test(unicodeForm)) warnings.push('non-ascii-hostname');

  const folded = confusableFold(unicodeForm);

  // 1. Exact match.
  if (domains.includes(hostname)) {
    return { allowed: true, decision: 'allowed', reason: 'allowlisted', hostname, warnings, matchedAllowlist: hostname };
  }

  // 2. Homoglyph / confusable: folds to an allowlisted domain but is not it.
  if (domains.includes(folded) && folded !== hostname) {
    return { allowed: false, decision: 'blocked', reason: 'homoglyph-lookalike', hostname, warnings: [...warnings, `confusable-of-${folded}`] };
  }
  // Punycode whose decoded form folds to an allowlisted domain.
  if (isPunycode) {
    const foldedAscii = confusableFold(domainToASCII(unicodeForm));
    if (domains.includes(foldedAscii) || domains.includes(folded)) {
      return { allowed: false, decision: 'blocked', reason: 'punycode-lookalike', hostname, warnings: [...warnings, 'punycode-decodes-to-allowlisted-domain'] };
    }
  }

  // 3. Subdomain of an allowlisted domain: NOT allowed by default.
  for (const d of domains) {
    if (hostname.endsWith(`.${d}`)) {
      return { allowed: false, decision: 'unknown', reason: 'subdomain-not-explicitly-allowlisted', hostname, warnings: [...warnings, `subdomain-of-${d}`], matchedAllowlist: d };
    }
  }

  // 4. Subdomain trick: allowlisted domain appears inside, but the real
  //    registrable host is something else (app.doppler.finance.evil.com).
  for (const d of domains) {
    if (hostname.includes(d) && hostname !== d) {
      return { allowed: false, decision: 'blocked', reason: 'subdomain-trick', hostname, warnings: [...warnings, `contains-allowlisted-${d}`] };
    }
  }

  // 5. TLD swap: same labels except the last (app.uniswap.com vs .org).
  const hostLabels = hostname.split('.');
  for (const d of domains) {
    const dLabels = d.split('.');
    if (dLabels.length === hostLabels.length && dLabels.length >= 2) {
      const sameExceptTld = dLabels.slice(0, -1).every((l, i) => l === hostLabels[i]);
      if (sameExceptTld && dLabels[dLabels.length - 1] !== hostLabels[hostLabels.length - 1]) {
        return { allowed: false, decision: 'blocked', reason: 'tld-swap', hostname, warnings: [...warnings, `tld-swap-of-${d}`] };
      }
    }
  }

  // 6. Hyphen/dot variant and brand-substring look-alikes.
  for (const d of domains) {
    const foldedHost = hostname.replace(/[.-]/g, '');
    const foldedAllow = d.replace(/[.-]/g, '');
    if (foldedHost === foldedAllow) {
      return { allowed: false, decision: 'blocked', reason: 'lookalike-separator-variant', hostname, warnings: [...warnings, `separator-variant-of-${d}`] };
    }
    for (const brand of _brandLabels(d)) {
      const squashed = hostLabels.map((l) => l.replace(/-/g, ''));
      if (squashed.some((l) => l.length > brand.length && l.includes(brand))) {
        return { allowed: false, decision: 'blocked', reason: 'lookalike-brand', hostname, warnings: [...warnings, `brand-lookalike-of-${d}`] };
      }
    }
  }

  // 7. Levenshtein-similar to an allowlisted domain.
  for (const d of domains) {
    const dist = levenshtein(hostname, d);
    if (dist > 0 && dist <= 2) {
      return { allowed: false, decision: 'blocked', reason: 'lookalike-levenshtein', hostname, warnings: [...warnings, `levenshtein-${dist}-from-${d}`] };
    }
  }

  // 8. Unknown: not allowed by default, needs explicit user approval.
  return { allowed: false, decision: 'unknown', reason: 'not-on-allowlist', hostname, warnings: [...warnings, 'unknown-domain-requires-explicit-user-approval'] };
}

module.exports = { checkDomain, loadAllowlist, getAllowlist, levenshtein, confusableFold, DEFAULT_ALLOWLIST_PATH };
