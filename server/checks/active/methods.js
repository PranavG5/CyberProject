/**
 * Active HTTP method testing.
 *
 * Asks the server which methods it allows and whether the cross-site-tracing
 * (TRACE) method is enabled. This is intentionally restrained: it sends an
 * OPTIONS request and a TRACE request, both of which are safe, and it reports
 * write methods only when the server *advertises* them — it never actually
 * sends a PUT or DELETE, because doing so could modify the target.
 */

import { createFinding, REF } from '../../lib/findings.js';
import { fetchUrl, tryFetch } from '../../lib/http-client.js';
import { headerValue } from '../../lib/parse.js';

const WRITE_METHODS = ['PUT', 'DELETE', 'PATCH'];

export default {
  id: 'active-methods',
  title: 'HTTP methods',
  description: 'Checks which HTTP methods the server allows, including TRACE and write methods.',
  active: true,

  async run(ctx) {
    const url = ctx.baseline?.finalUrl || ctx.target.url.toString();
    const findings = [];

    // OPTIONS: read the advertised method list.
    const options = await tryFetch(url, ctx, { method: 'OPTIONS', wantBody: false, followRedirects: false });
    const allow = options ? headerValue(options.headers, 'allow') : null;

    if (allow) {
      const methods = allow
        .split(',')
        .map((m) => m.trim().toUpperCase())
        .filter(Boolean);
      const writable = methods.filter((m) => WRITE_METHODS.includes(m));

      if (writable.length) {
        findings.push(
          createFinding({
            check: 'active-methods',
            title: `Server advertises write methods (${writable.join(', ')})`,
            severity: 'low',
            confidence: 'medium',
            impact:
              `The Allow header lists ${writable.join(', ')} for this resource. If these are reachable without ` +
              'authentication they let a client create, overwrite, or delete content directly over HTTP, ' +
              'bypassing the application. Sentinel reports this from the advertised list only — it did not send ' +
              'a write request — so confirm by hand whether they are actually enabled and unauthenticated.',
            remediation:
              'Disable WebDAV and write methods on anything that does not need them, at the web server or ' +
              'framework. Where a write method is required, require authentication and authorization for it.',
            evidence: `OPTIONS ${url}\nAllow: ${allow}`,
            references: [REF.owaspMisconfig, REF.owaspCheatSheets],
            target: url,
          }),
        );
      }
    }

    // TRACE: cross-site tracing. A body that echoes the request confirms it.
    let trace = null;
    try {
      trace = await fetchUrl(url, ctx, { method: 'TRACE', followRedirects: false });
    } catch {
      trace = null;
    }
    const traceEnabled =
      trace &&
      trace.status >= 200 &&
      trace.status < 300 &&
      (/^TRACE\s/im.test(trace.body || '') ||
        (headerValue(trace.headers, 'content-type') || '').includes('message/http'));

    if (traceEnabled) {
      findings.push(
        createFinding({
          check: 'active-methods',
          title: 'HTTP TRACE method is enabled (Cross-Site Tracing)',
          severity: 'low',
          confidence: 'high',
          impact:
            'TRACE echoes the request back, including headers the browser attaches automatically such as ' +
            'cookies and authorization. Combined with another flaw it enables Cross-Site Tracing, a way to ' +
            'read headers that were meant to be inaccessible to script. It has no legitimate use in production.',
          remediation:
            'Disable TRACE at the web server (nginx: it is off by default; Apache: TraceEnable off) or at the ' +
            'load balancer in front of the application.',
          evidence: `TRACE ${url} -> ${trace.status}; request was echoed in the response.`,
          references: [REF.owaspMisconfig],
          target: url,
        }),
      );
    }

    return findings;
  },
};
