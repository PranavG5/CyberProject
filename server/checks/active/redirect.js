/**
 * Active open-redirect testing.
 *
 * Injects an off-site URL into each parameter and checks whether the
 * application then sends the browser there — via a Location header on a 3xx, a
 * meta refresh, or a JavaScript location assignment. The sentinel host is a
 * .invalid domain that can never resolve, so the probe reveals the behaviour
 * without ever actually driving a browser to a real third party.
 */

import { createFinding, REF } from '../../lib/findings.js';
import { probe, describePoint, marker } from '../../lib/inject.js';

/** Parameter names that usually carry a redirect destination. Probed first. */
const REDIRECT_HINTS =
  /(^|[_-])(next|url|redirect|redir|return|returnurl|return_to|dest|destination|continue|goto|target|rurl|forward|callback|out|link)([_-]|$)/i;

export default {
  id: 'active-redirect',
  title: 'Open redirect',
  description: 'Actively probes parameters that can redirect the browser to an attacker-chosen site.',
  active: true,

  async run(ctx) {
    const points = ctx.injectionPoints || [];
    if (!points.length) return [];

    // Probe redirect-looking parameters first; they are where this lives.
    const ordered = [...points].sort(
      (a, b) => Number(REDIRECT_HINTS.test(b.param)) - Number(REDIRECT_HINTS.test(a.param)),
    );

    const findings = [];
    const limit = Math.min(ordered.length, ctx.maxInjectionPoints ?? 25);

    for (let i = 0; i < limit; i += 1) {
      if (ctx.budget.remaining <= 3 || ctx.signal?.aborted) break;
      const point = ordered[i];

      // A parameter that neither looks redirect-y nor carried a URL at baseline
      // is unlikely to redirect; skip it once the obvious ones are done to save
      // the budget for parameters that matter.
      const looksRelevant =
        REDIRECT_HINTS.test(point.param) || /^https?:|^\/\//i.test(point.params[point.param] || '');
      if (!looksRelevant && i >= 6) continue;

      const token = marker();
      const evil = `https://${token}.redirect-probe.invalid/`;
      const resp = await probe(point, evil, ctx);
      if (!resp) continue;

      const location = resp.headers?.location || '';
      const body = resp.body || '';

      let via = null;
      if (resp.status >= 300 && resp.status < 400 && locationPointsTo(location, token)) {
        via = `Location header (HTTP ${resp.status}): ${location}`;
      } else if (new RegExp(`http-equiv=["']?refresh[^>]*${token}\\.redirect-probe\\.invalid`, 'i').test(body)) {
        via = 'meta refresh in the response body';
      } else if (new RegExp(`location\\s*(=|\\.(href|replace|assign)\\s*\\()\\s*["'][^"']*${token}\\.redirect-probe\\.invalid`, 'i').test(body)) {
        via = 'JavaScript location assignment in the response body';
      }

      if (via) {
        findings.push(
          createFinding({
            check: 'active-redirect',
            title: 'Open redirect',
            severity: 'medium',
            confidence: 'high',
            impact:
              'This parameter sends the browser to a destination taken straight from the request, so an ' +
              'attacker can craft a link on your trusted domain that lands the victim on a site they control. ' +
              'It is a staple of phishing — the URL looks legitimate up to the redirect — and it can bypass ' +
              'protections that trust your origin, including some OAuth and SSO return-URL flows.',
            remediation:
              'Do not redirect to a raw user-supplied URL. Redirect only to a fixed allowlist of paths or ' +
              'hosts, or map an opaque token to the real destination server-side. If you must accept a path, ' +
              'accept only same-origin relative paths and reject anything with a scheme or a leading "//".',
            evidence: `${describePoint(point)}\nInjected ${evil}\nRedirected via ${via}`,
            references: [REF.owaspCheatSheets, REF.owaspTop10],
            target: point.action,
          }),
        );
      }
    }

    return findings;
  },
};

/** True when a Location header would actually send the browser to our host. */
function locationPointsTo(location, token) {
  if (!location) return false;
  try {
    // Resolve relative to an arbitrary base; only an absolute off-site URL to
    // our sentinel host counts as an open redirect.
    const resolved = new URL(location, 'https://sentinel.example');
    return resolved.hostname === `${token}.redirect-probe.invalid`;
  } catch {
    return false;
  }
}
