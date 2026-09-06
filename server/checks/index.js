/**
 * Check registry.
 *
 * Two tiers. Passive checks read what the target already returns and are always
 * eligible. Active checks send crafted input and only run when a scan explicitly
 * opts into active mode, because that traffic is intrusive by design.
 *
 * Order matters only for the progress display; checks are independent and each
 * receives the same shared scan context.
 */

import securityHeaders from './security-headers.js';
import tlsCheck from './tls.js';
import cookies from './cookies.js';
import informationDisclosure from './information-disclosure.js';
import contentSecurity from './content-security.js';
import cors from './cors.js';
import exposedFiles from './exposed-files.js';
import directoryListing from './directory-listing.js';
import dnsEmail from './dns-email.js';

import activeInjection from './active/injection.js';
import activeTraversal from './active/traversal.js';
import activeRedirect from './active/redirect.js';
import activeMethods from './active/methods.js';
import activeHeaders from './active/headers.js';
import activeContentDiscovery from './active/content-discovery.js';
import activeAuthBruteforce from './active/auth-bruteforce.js';

/** Passive checks: read-only, always available. */
export const PASSIVE_CHECKS = [
  securityHeaders,
  tlsCheck,
  cookies,
  contentSecurity,
  cors,
  informationDisclosure,
  exposedFiles,
  directoryListing,
  dnsEmail,
];

/**
 * Active checks: intrusive, run only in active mode.
 *
 * The injection-family checks run first so the request budget favours the
 * highest-severity probes; the two brute-force sweeps (content discovery and
 * login throttling) run last because they are the most request-hungry and are
 * the ones that should yield the budget when it is tight.
 */
export const ACTIVE_CHECKS = [
  activeInjection,
  activeTraversal,
  activeRedirect,
  activeMethods,
  activeHeaders,
  activeContentDiscovery,
  activeAuthBruteforce,
];

export const CHECKS = PASSIVE_CHECKS;
export const CHECK_IDS = PASSIVE_CHECKS.map((check) => check.id);
export const ACTIVE_CHECK_IDS = ACTIVE_CHECKS.map((check) => check.id);

/**
 * Choose which checks to run.
 *
 * @param {string[]} [ids]   restrict to these check ids (default: all eligible)
 * @param {boolean} [active] include the active tier
 */
export function selectChecks(ids, active = false) {
  const pool = active ? [...PASSIVE_CHECKS, ...ACTIVE_CHECKS] : PASSIVE_CHECKS;
  if (!ids || ids.length === 0) return pool;
  const wanted = new Set(ids);
  return pool.filter((check) => wanted.has(check.id));
}
