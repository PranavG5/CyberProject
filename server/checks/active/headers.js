/**
 * Active request-header injection testing: host-header injection and CRLF /
 * response-header injection.
 *
 * Host-header injection sends a poisoned Host (and X-Forwarded-Host) and checks
 * whether the application builds absolute URLs from it — the classic cause of
 * poisoned password-reset links and web-cache poisoning. CRLF injection sends
 * an encoded newline in a parameter and checks whether it becomes a real
 * response header, which would allow header and cookie injection.
 *
 * Both use unique markers, so a reflection is unambiguously caused by the probe.
 */

import { createFinding, REF } from '../../lib/findings.js';
import { tryFetch } from '../../lib/http-client.js';
import { marker, probeRawQuery, describePoint } from '../../lib/inject.js';

async function testHostHeader(ctx, url, findings) {
  const token = marker();
  const evilHost = `${token}.host-probe.invalid`;

  // Send the real host as the connection target but a forged Host header. The
  // guarded client still connects to the vetted address; only the header lies.
  const target = new URL(url);
  const resp = await tryFetch(url, ctx, {
    headers: { 'x-forwarded-host': evilHost, 'x-forwarded-server': evilHost },
    followRedirects: false,
  });
  if (!resp) return;

  const location = resp.headers?.location || '';
  const body = resp.body || '';

  const inRedirect = location.includes(evilHost);
  const inBody = body.includes(evilHost);

  if (inRedirect || inBody) {
    findings.push(
      createFinding({
        check: 'active-headers',
        title: 'Host header injection',
        severity: inRedirect ? 'medium' : 'low',
        confidence: inRedirect ? 'high' : 'medium',
        impact:
          'The application reflected an attacker-supplied X-Forwarded-Host value into ' +
          (inRedirect ? 'a redirect target' : 'the response body') +
          '. When absolute links are built from the incoming host, an attacker can poison them — most damaging ' +
          'in password-reset emails, where the reset link then points at the attacker\'s host and leaks the ' +
          'token. It also enables web-cache poisoning against other users.',
        remediation:
          'Do not build URLs from the incoming Host or X-Forwarded-* headers. Configure the canonical, ' +
          'externally-visible hostname explicitly and use it for all generated links. Validate Host against an ' +
          'allowlist of expected domains and reject anything else.',
        evidence:
          `${target.origin}\nSent X-Forwarded-Host: ${evilHost}\nReflected in ` +
          (inRedirect ? `Location: ${location}` : 'the response body'),
        references: [REF.owaspCheatSheets, REF.owaspMisconfig],
        target: target.origin,
      }),
    );
  }
}

async function testCrlf(ctx, points, findings) {
  const limit = Math.min(points.length, Math.ceil((ctx.maxInjectionPoints ?? 25) / 2));

  for (let i = 0; i < limit; i += 1) {
    if (ctx.budget.remaining <= 3 || ctx.signal?.aborted) break;
    const point = points[i];

    // Only query points can carry a raw-encoded CRLF this way.
    if (point.method !== 'GET') continue;

    const token = marker();
    // A percent-encoded CRLF followed by a header the server would not set. Sent
    // verbatim (see probeRawQuery) so the server receives %0d%0a, not %250d%250a.
    const payload = `x%0d%0aX-Sentinel-Crlf:${token}`;
    const resp = await probeRawQuery(point, payload, ctx);
    if (!resp) continue;

    const injected = headerFrom(resp.headers, 'x-sentinel-crlf');
    if (injected && injected.includes(token)) {
      findings.push(
        createFinding({
          check: 'active-headers',
          title: 'CRLF / HTTP response-header injection',
          severity: 'high',
          confidence: 'high',
          impact:
            'A carriage-return/line-feed sequence in this parameter became a real response header, which means ' +
            'an attacker controls the response headers. That allows injecting Set-Cookie (session fixation), ' +
            'poisoning caches, and in some clients splitting the response to forge body content.',
          remediation:
            'Strip or reject CR (\\r) and LF (\\n) from any value placed into a response header or redirect ' +
            'target. Most modern HTTP servers block this at the framework level; a hand-built header or ' +
            'redirect is the usual culprit.',
          evidence: `${describePoint(point)}\nInjected an encoded CRLF; the response carried the injected header X-Sentinel-Crlf: ${token}`,
          references: [REF.owaspCheatSheets, REF.owaspTop10],
          target: point.action,
        }),
      );
      return; // One confirmed instance is enough to act on.
    }
  }
}

/** Case-insensitive header read that tolerates the array form. */
function headerFrom(headers, name) {
  const value = headers?.[name.toLowerCase()];
  if (value === undefined || value === null) return null;
  return Array.isArray(value) ? value.join(', ') : String(value);
}

export default {
  id: 'active-headers',
  title: 'Header injection',
  description: 'Actively probes for host-header injection and CRLF response-header injection.',
  active: true,

  async run(ctx) {
    const url = ctx.baseline?.finalUrl || ctx.target.url.toString();
    const findings = [];

    if (ctx.budget.remaining > 4) await testHostHeader(ctx, url, findings);

    const points = ctx.injectionPoints || [];
    if (points.length && ctx.budget.remaining > 4) await testCrlf(ctx, points, findings);

    return findings;
  },
};
