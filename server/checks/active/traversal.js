/**
 * Active path traversal / local file inclusion testing.
 *
 * Sends traversal sequences through each injection point and looks for the
 * unmistakable contents of well-known system files. The signatures are specific
 * enough (the exact shape of /etc/passwd lines, the section headers of a Windows
 * .ini) that a match is very hard to produce by accident, and every match is
 * checked against the baseline so a page that always contains the string is not
 * mistaken for a vulnerability.
 *
 * Read-only by construction: it requests files, never writes or deletes.
 */

import { createFinding, REF } from '../../lib/findings.js';
import { probe, baselineFor, describePoint } from '../../lib/inject.js';

/** Traversal payloads, including a few common filter-bypass encodings. */
const PAYLOADS = [
  '../../../../../../etc/passwd',
  '....//....//....//....//etc/passwd',
  '..%2f..%2f..%2f..%2f..%2fetc%2fpasswd',
  '/etc/passwd',
  '../../../../../../windows/win.ini',
  '..\\..\\..\\..\\windows\\win.ini',
];

/** Signatures of the files above. Deliberately strict. */
const SIGNATURES = [
  { pattern: /root:.*:0:0:.*:\/.*:\/.*/, name: '/etc/passwd', file: 'unix-passwd' },
  { pattern: /\[extensions\][\s\S]{0,200}\[fonts\]/i, name: 'windows/win.ini', file: 'win-ini' },
  { pattern: /\[fonts\]|\[mci extensions\]/i, name: 'windows/win.ini', file: 'win-ini' },
];

function detect(body, baseBody) {
  for (const sig of SIGNATURES) {
    if (sig.pattern.test(body) && !sig.pattern.test(baseBody)) {
      const match = body.match(sig.pattern);
      return { name: sig.name, excerpt: (match?.[0] || '').slice(0, 160) };
    }
  }
  return null;
}

export default {
  id: 'active-traversal',
  title: 'Path traversal / LFI',
  description: 'Actively probes parameters for directory traversal and local file inclusion.',
  active: true,

  async run(ctx) {
    const points = ctx.injectionPoints || [];
    if (!points.length) return [];

    const findings = [];
    const limit = Math.min(points.length, ctx.maxInjectionPoints ?? 25);

    for (let i = 0; i < limit; i += 1) {
      if (ctx.budget.remaining <= 4 || ctx.signal?.aborted) break;
      const point = points[i];
      const baseline = await baselineFor(point, ctx);
      const baseBody = baseline?.body || '';

      let hit = null;
      for (const payload of PAYLOADS) {
        if (ctx.budget.remaining <= 4) break;
        const resp = await probe(point, payload, ctx);
        if (!resp) continue;
        const found = detect(resp.body || '', baseBody);
        if (found) {
          hit = { payload, ...found };
          break;
        }
      }

      if (hit) {
        findings.push(
          createFinding({
            check: 'active-traversal',
            title: 'Path traversal / local file inclusion',
            severity: 'critical',
            confidence: 'high',
            impact:
              `This parameter served the contents of ${hit.name} when given a directory-traversal path. The ` +
              'application builds a filesystem path from user input without confining it, so an attacker can ' +
              'read arbitrary files the server process can access — configuration, credentials, source code, ' +
              'and secrets. Where the read file is later executed or included, this escalates to code execution.',
            remediation:
              'Do not build file paths from user input. Map the input to an allowlist of permitted files, or ' +
              'resolve the final path and verify it stays inside the intended directory (reject any result ' +
              'outside it after resolving "..", symlinks, and encodings). Run the service with least privilege.',
            evidence:
              `${describePoint(point)}\nPayload: ${hit.payload}\nResponse contained ${hit.name}:\n  ${hit.excerpt}`,
            references: [REF.owaspTop10, REF.owaspCheatSheets],
            target: point.action,
          }),
        );
      }
    }

    return findings;
  },
};
