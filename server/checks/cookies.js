/**
 * Cookie attribute checks.
 *
 * Session cookies are the keys to a logged-in account, and the attributes that
 * protect them are easy to omit because everything still works without them.
 * All of this is read from Set-Cookie headers already returned by the baseline
 * request, so no extra traffic and no session handling is involved.
 */

import { createFinding, REF } from '../lib/findings.js';
import { parseSetCookie } from '../lib/parse.js';

/**
 * Cookie names that very likely carry authentication or session state.
 *
 * The keyword only has to start a segment; requiring a separator after it too
 * would miss the most common names in the world (Django ships `sessionid` and
 * `csrftoken`, neither of which has a trailing delimiter). Framework defaults
 * that embed the keyword mid-name, like PHPSESSID, are listed explicitly.
 */
const SESSION_NAME_PATTERN =
  /(^|[._-])(sess|sid|auth|token|jwt|login|remember|csrf|xsrf)|^(phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|laravel_session|_session_id)$/i;

const looksLikeSession = (name) => SESSION_NAME_PATTERN.test(name);

export default {
  id: 'cookies',
  title: 'Cookie security attributes',
  description: 'Inspects Set-Cookie headers for the flags that keep session cookies from being stolen.',

  async run(ctx) {
    const response = ctx.baseline;
    if (!response) return [];

    const rawCookies = response.setCookie || [];
    if (rawCookies.length === 0) return [];

    const isHttps = new URL(response.finalUrl || response.url).protocol === 'https:';
    const findings = [];

    const missingSecure = [];
    const missingHttpOnly = [];
    const missingSameSite = [];
    const sameSiteNoneInsecure = [];
    const badPrefix = [];
    const overlyBroadDomain = [];

    for (const raw of rawCookies) {
      const cookie = parseSetCookie(raw);
      const attrs = cookie.attributes;
      const isSession = looksLikeSession(cookie.name);
      const redacted = `${cookie.name}=${cookie.value ? '<redacted>' : ''}; ${[...attrs.keys()].join('; ')}`;

      if (isHttps && !attrs.has('secure')) {
        missingSecure.push({ cookie, isSession, redacted });
      }
      if (!attrs.has('httponly')) {
        missingHttpOnly.push({ cookie, isSession, redacted });
      }

      const sameSite = attrs.get('samesite');
      if (!sameSite) {
        missingSameSite.push({ cookie, isSession, redacted });
      } else if (String(sameSite).toLowerCase() === 'none' && !attrs.has('secure')) {
        sameSiteNoneInsecure.push({ cookie, redacted });
      }

      // Cookie name prefixes are contracts the browser enforces; a cookie that
      // claims one and does not honour it is simply rejected.
      if (cookie.name.startsWith('__Secure-') && !attrs.has('secure')) {
        badPrefix.push({ cookie, reason: '__Secure- requires the Secure attribute', redacted });
      }
      if (cookie.name.startsWith('__Host-')) {
        const problems = [];
        if (!attrs.has('secure')) problems.push('missing Secure');
        if (attrs.has('domain')) problems.push('must not set Domain');
        if (attrs.get('path') !== '/') problems.push('Path must be exactly /');
        if (problems.length) {
          badPrefix.push({ cookie, reason: `__Host- ${problems.join(', ')}`, redacted });
        }
      }

      const domain = attrs.get('domain');
      if (typeof domain === 'string' && isSession) {
        const normalized = domain.replace(/^\./, '');
        // A two-label domain scope on a session cookie shares it with every
        // subdomain, including ones you may not control.
        if (normalized.split('.').length <= 2) {
          overlyBroadDomain.push({ cookie, domain, redacted });
        }
      }
    }

    const severityFor = (entries, base) => (entries.some((e) => e.isSession) ? base : downgrade(base));

    if (missingSecure.length) {
      findings.push(
        createFinding({
          check: 'cookies',
          title: `${missingSecure.length} cookie(s) set over HTTPS without the Secure attribute`,
          severity: severityFor(missingSecure, 'high'),
          impact:
            'A cookie without Secure is sent on plain HTTP requests too. Any request to an http:// URL on this ' +
            'domain — a stale bookmark, a hardcoded link, an attacker-injected image tag — puts the cookie on ' +
            'the wire in clear text where anyone on the network path can read it. For a session cookie that is ' +
            'a complete account takeover.',
          remediation:
            'Add the Secure attribute to every cookie set over HTTPS:\n\n' +
            '  Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax; Path=/\n\n' +
            'Most frameworks expose this as a "secure" cookie option; enable it in the production config.',
          evidence: missingSecure.map((e) => e.redacted).join('\n'),
          references: [REF.owaspSessionMgmt, REF.mdnCookies],
          confidence: 'high',
        }),
      );
    }

    if (missingHttpOnly.length) {
      findings.push(
        createFinding({
          check: 'cookies',
          title: `${missingHttpOnly.length} cookie(s) accessible to JavaScript (no HttpOnly)`,
          severity: severityFor(missingHttpOnly, 'medium'),
          impact:
            'Without HttpOnly, page JavaScript can read the cookie through document.cookie. That means any ' +
            'cross-site scripting flaw anywhere on the site — including in a third-party script you embed — ' +
            'can exfiltrate the session and let the attacker log in as the user.',
          remediation:
            'Add HttpOnly to any cookie the browser\'s own JavaScript does not need to read. Session and ' +
            'authentication cookies should always have it. Cookies deliberately read by client-side code ' +
            '(a theme preference, a CSRF token in the double-submit pattern) are legitimate exceptions.',
          evidence: missingHttpOnly.map((e) => e.redacted).join('\n'),
          references: [REF.owaspSessionMgmt, REF.mdnCookies],
          confidence: missingHttpOnly.some((e) => e.isSession) ? 'high' : 'medium',
        }),
      );
    }

    if (missingSameSite.length) {
      findings.push(
        createFinding({
          check: 'cookies',
          title: `${missingSameSite.length} cookie(s) without an explicit SameSite attribute`,
          severity: severityFor(missingSameSite, 'low'),
          impact:
            'SameSite decides whether the cookie rides along on requests started by other websites. Current ' +
            'browsers default to Lax, which blocks the worst cases, but the default is not uniform across ' +
            'browsers or versions. Being explicit is what makes cross-site request forgery protection reliable ' +
            'rather than incidental.',
          remediation:
            'Set SameSite explicitly. SameSite=Lax suits most session cookies; use Strict for high-value ' +
            'actions, and SameSite=None; Secure only for cookies that genuinely must work in a third-party ' +
            'context such as an embedded widget.',
          evidence: missingSameSite.map((e) => e.redacted).join('\n'),
          references: [REF.mdnSameSite, REF.owaspSessionMgmt],
          confidence: 'medium',
        }),
      );
    }

    if (sameSiteNoneInsecure.length) {
      findings.push(
        createFinding({
          check: 'cookies',
          title: 'Cookie uses SameSite=None without Secure',
          severity: 'medium',
          impact:
            'Browsers reject SameSite=None cookies that are not also marked Secure, so these cookies are ' +
            'simply dropped. Whatever functionality depends on them is silently broken.',
          remediation: 'Add the Secure attribute alongside SameSite=None, or switch to SameSite=Lax.',
          evidence: sameSiteNoneInsecure.map((e) => e.redacted).join('\n'),
          references: [REF.mdnSameSite],
          confidence: 'high',
        }),
      );
    }

    if (badPrefix.length) {
      findings.push(
        createFinding({
          check: 'cookies',
          title: 'Cookie name prefix requirements are not met',
          severity: 'medium',
          impact:
            'The __Secure- and __Host- prefixes are a contract with the browser: the browser will refuse to ' +
            'store a cookie that carries the prefix without meeting its conditions. These cookies are being ' +
            'discarded, so the feature relying on them does not work.',
          remediation:
            '__Secure- cookies must set Secure. __Host- cookies must set Secure, must set Path=/, and must ' +
            'not set Domain. Fix the attributes or drop the prefix.',
          evidence: badPrefix.map((e) => `${e.cookie.name}: ${e.reason}`).join('\n'),
          references: [REF.mdnCookies, REF.owaspSessionMgmt],
          confidence: 'high',
        }),
      );
    }

    if (overlyBroadDomain.length) {
      findings.push(
        createFinding({
          check: 'cookies',
          title: 'Session cookie is scoped to the whole registrable domain',
          severity: 'low',
          impact:
            'A Domain attribute this broad sends the session cookie to every subdomain. If any subdomain is ' +
            'run by another team, hosted by a third party, or left pointing at a decommissioned service, ' +
            'whoever controls it receives your users\' session cookies.',
          remediation:
            'Omit the Domain attribute so the cookie stays host-only, or scope it to the narrowest domain that ' +
            'actually needs it. The __Host- prefix enforces host-only scoping.',
          evidence: overlyBroadDomain.map((e) => `${e.cookie.name} -> Domain=${e.domain}`).join('\n'),
          references: [REF.owaspSessionMgmt, REF.mdnCookies],
          confidence: 'medium',
        }),
      );
    }

    return findings;
  },
};

function downgrade(severity) {
  const ladder = { critical: 'high', high: 'medium', medium: 'low', low: 'info', info: 'info' };
  return ladder[severity] || severity;
}
