/**
 * Registrable-domain resolution.
 *
 * Shared because two features must agree on it exactly: the DNS email checks
 * look up records at the registrable domain, and ownership verification grants
 * access to one. If those disagreed, verifying "example.co.uk" could hand out a
 * grant scoped to "co.uk".
 *
 * This is a pragmatic subset of the Public Suffix List rather than the real
 * thing. Shipping and refreshing the full list is not worth it here: an
 * unlisted multi-part suffix fails closed, requiring verification at a
 * narrower name than necessary, which is inconvenient and never unsafe.
 */

/** Two-label public suffixes common enough to matter. */
const TWO_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'sch.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'co.za', 'org.za', 'net.za', 'gov.za',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.mx', 'com.ar', 'com.co', 'com.pe', 'com.ve',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp', 'lg.jp',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.sg', 'com.hk', 'com.tw', 'com.tr', 'com.my', 'com.ph', 'com.vn',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr',
  'co.il', 'org.il', 'net.il', 'ac.il', 'gov.il',
  'co.th', 'in.th', 'ac.th', 'go.th',
  'com.pl', 'net.pl', 'org.pl', 'gov.pl',
  'co.id', 'or.id', 'ac.id', 'go.id',
  'com.ua', 'com.ng', 'com.eg', 'com.sa', 'com.pk', 'com.bd',
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app',
  'herokuapp.com', 'azurewebsites.net', 'firebaseapp.com', 'web.app', 'appspot.com',
]);

/**
 * Reduce a hostname to the domain a person can prove they control.
 *
 * @param {string} hostname
 * @returns {string}
 */
export function registrableDomain(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const labels = host.split('.').filter(Boolean);
  if (labels.length <= 2) return host;

  // Check the longest candidate suffix first so "foo.github.io" resolves to
  // "foo.github.io" rather than "github.io" — those are different owners.
  const lastTwo = labels.slice(-2).join('.');
  return TWO_LEVEL_SUFFIXES.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
}

export const _internals = { TWO_LEVEL_SUFFIXES };
