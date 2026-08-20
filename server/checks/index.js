/**
 * Check registry.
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

export const CHECKS = [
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

export const CHECK_IDS = CHECKS.map((check) => check.id);

export function selectChecks(ids) {
  if (!ids || ids.length === 0) return CHECKS;
  const wanted = new Set(ids);
  return CHECKS.filter((check) => wanted.has(check.id));
}
