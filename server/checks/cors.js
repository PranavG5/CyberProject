/**
 * Cross-Origin Resource Sharing configuration check.
 *
 * Issues one additional GET carrying a synthetic Origin header and observes how
 * the server answers. Nothing is exploited: the probe is an ordinary request
 * that any browser would make, and the response is only read, never acted on.
 */

import { createFinding, REF } from '../lib/findings.js';
import { headerValue } from '../lib/parse.js';
import { tryFetch } from '../lib/http-client.js';

/** A syntactically valid origin that is obviously not affiliated with the target. */
const PROBE_ORIGIN = 'https://cors-probe.sentinel-scanner.invalid';

export default {
  id: 'cors',
  title: 'Cross-origin resource sharing',
  description: 'Checks whether the server hands out its responses to arbitrary other websites.',

  async run(ctx) {
    const url = ctx.baseline?.finalUrl || ctx.target.url.toString();
    const response = await tryFetch(url, ctx, {
      headers: { origin: PROBE_ORIGIN },
      wantBody: false,
    });
    if (!response) return [];

    const allowOrigin = headerValue(response.headers, 'access-control-allow-origin');
    if (!allowOrigin) return [];

    const allowCredentials =
      (headerValue(response.headers, 'access-control-allow-credentials') || '').trim().toLowerCase() === 'true';
    const findings = [];
    const evidence =
      `Request:  Origin: ${PROBE_ORIGIN}\n` +
      `Response: Access-Control-Allow-Origin: ${allowOrigin}` +
      (allowCredentials ? '\n          Access-Control-Allow-Credentials: true' : '');

    const reflected = allowOrigin.trim() === PROBE_ORIGIN;

    if (reflected && allowCredentials) {
      findings.push(
        createFinding({
          check: 'cors',
          title: 'CORS reflects any origin and allows credentials',
          severity: 'high',
          impact:
            'The server echoes back whatever Origin it is given and tells the browser to include cookies. ' +
            'That combination lets any website a logged-in user visits read this site\'s authenticated ' +
            'responses with the user\'s own session — the same-origin policy is effectively switched off for ' +
            'this endpoint. An attacker only needs the victim to open a page they control.',
          remediation:
            'Do not reflect the Origin header. Compare it against an explicit allowlist and echo it back only ' +
            'on a match:\n\n' +
            '  const allowed = new Set(["https://app.example.com"]);\n' +
            '  if (allowed.has(req.headers.origin)) {\n' +
            '    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);\n' +
            '    res.setHeader("Vary", "Origin");\n' +
            '  }\n\n' +
            'Keep Access-Control-Allow-Credentials: true only for origins that genuinely need authenticated ' +
            'cross-origin access.',
          evidence,
          references: [REF.mdnCors, REF.owaspCheatSheets, REF.owaspTop10],
          confidence: 'high',
        }),
      );
    } else if (reflected) {
      findings.push(
        createFinding({
          check: 'cors',
          title: 'CORS policy reflects arbitrary origins',
          severity: 'medium',
          impact:
            'The server returns whatever Origin it receives, so any site can read responses from this ' +
            'endpoint. Credentials are not currently allowed, which limits this to data reachable without a ' +
            'session — but the reflection pattern becomes a serious hole the moment credentials are enabled, ' +
            'or if the endpoint is reachable from an internal network.',
          remediation:
            'Replace the reflection with an explicit allowlist of origins, and add "Vary: Origin" so caches ' +
            'do not serve one origin\'s response to another.',
          evidence,
          references: [REF.mdnCors, REF.owaspCheatSheets],
          confidence: 'high',
        }),
      );
    } else if (allowOrigin.trim() === '*' && allowCredentials) {
      findings.push(
        createFinding({
          check: 'cors',
          title: 'CORS sends a wildcard origin together with credentials',
          severity: 'medium',
          impact:
            'Browsers reject the combination of Access-Control-Allow-Origin: * and ' +
            'Access-Control-Allow-Credentials: true, so credentialed cross-origin requests to this endpoint ' +
            'fail. The configuration signals an intent to share authenticated data broadly, which is worth ' +
            'reviewing regardless.',
          remediation:
            'Decide which it should be. For public, unauthenticated data keep the wildcard and drop ' +
            'Allow-Credentials. For authenticated sharing, echo a specific allowlisted origin instead of "*".',
          evidence,
          references: [REF.mdnCors],
          confidence: 'high',
        }),
      );
    } else if (allowOrigin.trim() === '*') {
      findings.push(
        createFinding({
          check: 'cors',
          title: 'Resource is readable by any origin (Access-Control-Allow-Origin: *)',
          severity: 'info',
          impact:
            'Any website can read this response. For a public page, a CDN asset, or an open API that is the ' +
            'intended behaviour. It is only a problem if this endpoint ever returns data that depends on who ' +
            'is asking.',
          remediation:
            'No action needed if the content is genuinely public. If any part of the response varies by user ' +
            'or session, replace the wildcard with an explicit origin allowlist.',
          evidence,
          references: [REF.mdnCors],
          confidence: 'high',
        }),
      );
    }

    // A null origin is granted by some frameworks and is reachable from any
    // sandboxed iframe, which makes it equivalent to a wildcard for attackers.
    if (allowOrigin.trim().toLowerCase() === 'null') {
      findings.push(
        createFinding({
          check: 'cors',
          title: 'CORS allows the "null" origin',
          severity: allowCredentials ? 'high' : 'medium',
          impact:
            'Any sandboxed iframe, data: URL, or document from a redirect chain presents Origin: null. ' +
            'Allowing it means an attacker can obtain that origin trivially from a page they control.',
          remediation: 'Remove "null" from the allowed origins and list real origins explicitly.',
          evidence,
          references: [REF.mdnCors, REF.owaspCheatSheets],
          confidence: 'high',
        }),
      );
    }

    return findings;
  },
};
