/**
 * Domain ownership verification.
 *
 * A scanner reachable by the public is a request-forgery proxy with the
 * operator's name on it: strangers can aim it at third parties, and it is the
 * operator's IP in the target's logs. The SSRF guard prevents reaching internal
 * networks; it deliberately does nothing about scanning arbitrary public sites,
 * because that is the tool's whole purpose. Proving control of the target is
 * the control that actually addresses this.
 *
 * The design constraint that shapes everything here is that a serverless
 * deployment has no database and no shared memory between invocations. So:
 *
 *   - Challenge tokens are derived, not stored. HMAC(secret, domain) is stable
 *     across cold starts, unguessable without the secret, and needs no
 *     persistence — the DNS record a user adds on Monday still matches on
 *     Friday, from a different machine, with nothing written down.
 *   - Grants are signed, not stored. The proof of a completed verification
 *     lives in the user's own cookie, authenticated by the same secret.
 *
 * The result is stateless verification: no database, no KV store, no cleanup.
 */

import crypto from 'node:crypto';
import dns from 'node:dns/promises';

import config from '../config.js';
import { registrableDomain } from './domain.js';
import { tryFetch } from './http-client.js';
import { RequestQueue, RequestBudget } from './rate-limiter.js';

/** Where the proof lives, in either form. */
export const DNS_PREFIX = '_sentinel';
export const FILE_PATH = '/.well-known/sentinel-verify.txt';
export const RECORD_PREFIX = 'sentinel-verify=';

/** How long a completed verification stays valid. */
const GRANT_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export const COOKIE_NAME = 'sentinel_grant';

const base64url = (buffer) => Buffer.from(buffer).toString('base64url');

/**
 * Whether this instance can verify at all.
 *
 * Without a stable secret, tokens would change on every cold start and no
 * verification could ever succeed. Failing closed with a clear message beats
 * silently issuing challenges that can never be met.
 */
export function verificationAvailable() {
  return typeof config.secret === 'string' && config.secret.length >= 16;
}

function hmac(input) {
  if (!verificationAvailable()) {
    throw Object.assign(new Error('SENTINEL_SECRET is not configured.'), {
      code: 'NO_SECRET',
      status: 503,
    });
  }
  return crypto.createHmac('sha256', config.secret).update(input).digest();
}

/**
 * The token proving control of one domain. Stable for as long as the secret is.
 * @param {string} domain registrable domain
 */
export function tokenFor(domain) {
  return base64url(hmac(`sentinel-domain-verification:v1:${domain}`)).slice(0, 32);
}

/**
 * Everything a user needs to prove they control this hostname.
 * @param {string} hostname
 */
export function challengeFor(hostname) {
  const domain = registrableDomain(hostname);
  const token = tokenFor(domain);

  return {
    domain,
    token,
    dns: {
      name: `${DNS_PREFIX}.${domain}`,
      type: 'TXT',
      value: `${RECORD_PREFIX}${token}`,
    },
    file: {
      url: `https://${domain}${FILE_PATH}`,
      path: FILE_PATH,
      contents: token,
    },
  };
}

/** Look for the TXT record, accepting it at `_sentinel.<domain>` or the apex. */
async function checkDnsProof(domain, token) {
  const expected = `${RECORD_PREFIX}${token}`;

  for (const name of [`${DNS_PREFIX}.${domain}`, domain]) {
    try {
      const records = await dns.resolveTxt(name);
      const flattened = records.map((chunks) => chunks.join('').trim());
      if (flattened.some((record) => record === expected || record === token)) {
        return { verified: true, method: `DNS TXT at ${name}` };
      }
    } catch {
      // NXDOMAIN or no TXT records: try the next name.
    }
  }
  return { verified: false };
}

/**
 * Look for the token in a well-known file.
 *
 * Fetched through the same guarded client as everything else, so this cannot
 * become an SSRF hole of its own.
 */
async function checkFileProof(domain, token) {
  const ctx = {
    queue: new RequestQueue({ concurrency: 2, delayMs: 50 }),
    budget: new RequestBudget(6),
    timeoutMs: 8000,
    maxBodyBytes: 4096,
    allowPrivateTargets: config.allowPrivateTargets,
  };

  for (const scheme of ['https', 'http']) {
    const response = await tryFetch(`${scheme}://${domain}${FILE_PATH}`, ctx, {});
    if (response?.status !== 200) continue;
    if ((response.body || '').trim().includes(token)) {
      return { verified: true, method: `${FILE_PATH} over ${scheme.toUpperCase()}` };
    }
  }
  return { verified: false };
}

/**
 * Check both proofs. DNS first: it is cheaper and cannot be satisfied by
 * someone who merely has write access to a path on a shared host.
 *
 * @returns {Promise<{verified: boolean, method?: string, domain: string}>}
 */
export async function checkOwnership(hostname) {
  const domain = registrableDomain(hostname);
  const token = tokenFor(domain);

  const viaDns = await checkDnsProof(domain, token);
  if (viaDns.verified) return { ...viaDns, domain };

  const viaFile = await checkFileProof(domain, token);
  if (viaFile.verified) return { ...viaFile, domain };

  return { verified: false, domain };
}

/* ------------------------------------------------------------------ grants */

/**
 * Issue a signed, expiring grant listing the domains this browser has proven.
 * The cookie is the entire store; the server keeps nothing.
 */
export function issueGrant(domains, previous = []) {
  const unique = [...new Set([...previous, ...domains])].slice(-20);
  const payload = base64url(
    JSON.stringify({ d: unique, e: Date.now() + GRANT_TTL_MS }),
  );
  return `${payload}.${base64url(hmac(payload))}`;
}

/**
 * Read a grant, returning the domains it authorizes.
 * Any tampering, expiry, or malformation yields an empty list.
 */
export function readGrant(value) {
  if (!value || typeof value !== 'string' || !verificationAvailable()) return [];

  const separator = value.lastIndexOf('.');
  if (separator <= 0) return [];

  const payload = value.slice(0, separator);
  const signature = value.slice(separator + 1);

  let expected;
  try {
    expected = base64url(hmac(payload));
  } catch {
    return [];
  }

  // Constant-time compare so a signature cannot be recovered byte by byte.
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return [];

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed || !Array.isArray(parsed.d)) return [];
    if (typeof parsed.e !== 'number' || parsed.e < Date.now()) return [];
    return parsed.d.filter((entry) => typeof entry === 'string');
  } catch {
    return [];
  }
}

/** Is this hostname covered by an existing grant? */
export function grantCovers(domains, hostname) {
  return domains.includes(registrableDomain(hostname));
}

/** Parse a Cookie header into a plain object. */
export function parseCookies(header) {
  const jar = {};
  for (const part of String(header || '').split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    jar[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
  }
  return jar;
}

/** Build the Set-Cookie value for a grant. */
export function grantCookie(grant) {
  return (
    `${COOKIE_NAME}=${encodeURIComponent(grant)}; Path=/; HttpOnly; SameSite=Lax; Secure; ` +
    `Max-Age=${Math.floor(GRANT_TTL_MS / 1000)}`
  );
}
