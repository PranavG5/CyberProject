/**
 * Target URL parsing and normalization.
 *
 * Users type "example.com", "https://example.com/app?x=1#frag", or paste
 * something with stray whitespace. Everything downstream assumes a clean,
 * validated origin, so all that messiness is resolved exactly once, here.
 */

import { classifyHostname } from './ssrf-guard.js';

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

/**
 * ASCII control characters and space, plus the Unicode blanks and zero-width
 * joiners that the URL parser would silently strip. The stripping is the
 * dangerous part: it lets a string validate as one host and fetch another.
 */
const CONTROL_OR_BLANK = /[\u0000-\u0020\u007f-\u009f\u00a0\u1680\u2000-\u200d\u2028-\u2029\u202f\u205f\u3000\ufeff]/;

export class InvalidTargetError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InvalidTargetError';
  }
}

/**
 * @param {string} input raw user input
 * @returns {{ url: URL, origin: string, hostname: string, port: number, isHttps: boolean }}
 */
export function parseTarget(input) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new InvalidTargetError('Enter a URL to scan.');
  if (raw.length > 2048) throw new InvalidTargetError('That URL is unreasonably long.');

  if (CONTROL_OR_BLANK.test(raw)) {
    throw new InvalidTargetError('URL contains whitespace or hidden control characters.');
  }

  const hadScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  const candidate = hadScheme ? raw : `https://${raw}`;

  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new InvalidTargetError(`"${raw}" is not a valid URL.`);
  }

  if (!ALLOWED_PROTOCOLS.has(url.protocol)) {
    throw new InvalidTargetError(
      `Only http:// and https:// targets are supported (got "${url.protocol}").`,
    );
  }

  if (url.username || url.password) {
    throw new InvalidTargetError('Remove the embedded credentials from the URL before scanning.');
  }

  if (!url.hostname) throw new InvalidTargetError('URL is missing a hostname.');

  // A bare hostname with no dot is almost always a typo or an internal name;
  // requiring a dotted name keeps accidental intranet scans out.
  const isIpLiteral = /^\d+\.\d+\.\d+\.\d+$/.test(url.hostname) || url.hostname.startsWith('[');
  if (!isIpLiteral && !url.hostname.includes('.')) {
    throw new InvalidTargetError(
      `"${url.hostname}" does not look like a public domain name. Include the full domain, e.g. example.com.`,
    );
  }

  url.hash = '';

  return {
    url,
    origin: url.origin,
    hostname: url.hostname,
    port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
    isHttps: url.protocol === 'https:',
    hadScheme,
    /** True when the hostname is internal by naming convention. */
    looksInternal: !classifyHostname(url.hostname).safe,
  };
}

/** Resolve a possibly-relative path against the target origin. */
export function resolvePath(baseUrl, path) {
  return new URL(path, baseUrl).toString();
}
