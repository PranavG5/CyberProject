/**
 * Active injection testing: reflected XSS, error-based SQL injection, and
 * server-side template injection.
 *
 * These three are grouped because they share the expensive part — discovering
 * injection points and fetching a baseline for each — so probing them together
 * costs one baseline per point instead of three.
 *
 * Every finding is baseline-relative. A marker is random, so if it appears in a
 * probe response it got there because we sent it; an error string or a computed
 * value counts only when it is absent from the untouched baseline. That is what
 * keeps this from firing on a site that echoes all input or always shows the
 * same error page.
 */

import { createFinding, REF } from '../../lib/findings.js';
import { marker, probe, baselineFor, describePoint } from '../../lib/inject.js';
import { isHtml } from '../../lib/parse.js';

/** Database error signatures that indicate our quote reached a SQL parser. */
const SQL_ERROR_SIGNATURES = [
  /SQL syntax.*MySQL/i,
  /you have an error in your sql syntax/i,
  /warning:\s+mysqli?/i,
  /unclosed quotation mark after the character string/i,
  /quoted string not properly terminated/i,
  /ORA-\d{5}/,
  /PostgreSQL.*ERROR/i,
  /pg_query\(\)|pg_exec\(\)/i,
  /SQLite3?::|SQLSTATE\[/i,
  /System\.Data\.SqlClient\./i,
  /Microsoft OLE DB Provider for (ODBC|SQL Server)/i,
  /valid MySQL result|mysql_num_rows\(\)/i,
  /supplied argument is not a valid MySQL/i,
];

/** A product that is very unlikely to appear on a page by chance. */
const SSTI_A = 1_9937;
const SSTI_B = 7_919;
const SSTI_PRODUCT = String(SSTI_A * SSTI_B); // 157,910,003 -> unmistakable

/** Template syntaxes to try; each should evaluate the arithmetic if vulnerable. */
const SSTI_PAYLOADS = [
  (m) => `${m}{{${SSTI_A}*${SSTI_B}}}`, // Jinja2, Twig, Nunjucks, Angular
  (m) => `${m}\${${SSTI_A}*${SSTI_B}}`, // JSP EL, Thymeleaf, Freemarker-ish
  (m) => `${m}<%= ${SSTI_A}*${SSTI_B} %>`, // ERB, EJS
  (m) => `${m}#{${SSTI_A}*${SSTI_B}}`, // Ruby, some template engines
];

function testXss(point, baseline, probeResp, token) {
  if (!probeResp || !isHtml(probeResp)) return null;
  const body = probeResp.body || '';

  const rawTag = `${token}<svg`;
  const rawAttr = `${token}"`;
  const escapedTag = `${token}&lt;svg`;

  // The dangerous case: our angle bracket and tag name survived unescaped, so a
  // real <script>/<svg onload> payload would execute in the page.
  if (body.includes(rawTag)) {
    return {
      severity: 'high',
      title: 'Reflected cross-site scripting (unescaped HTML reflection)',
      confidence: 'high',
      impact:
        'Input sent in this parameter is reflected into the page without HTML encoding, so an attacker can ' +
        'inject markup that the browser executes as script. A crafted link to this endpoint runs JavaScript ' +
        "in the victim's session — reading cookies, making authenticated requests, or rewriting the page. " +
        'This was confirmed by observing an injected tag survive unescaped in the response.',
      remediation:
        'Contextually encode all output. HTML-encode < > " \' & when placing user input in HTML; use your ' +
        "framework's auto-escaping templates rather than string concatenation. Add a Content-Security-Policy " +
        "that forbids inline script ('script-src' without 'unsafe-inline') as defense in depth.",
      evidence: `${describePoint(point)}\nReflected payload survived unescaped: ${rawTag}…`,
      references: [REF.owaspCsp, REF.owaspCheatSheets, REF.owaspTop10],
    };
  }

  // Reflected but escaped: worth an informational note, not a vulnerability.
  if (body.includes(rawAttr) && !body.includes(escapedTag) && !body.includes(rawTag)) {
    return {
      severity: 'low',
      title: 'Reflected input inside an HTML attribute',
      confidence: 'medium',
      impact:
        'This parameter is reflected into the page and a double-quote survived unescaped, which can break out ' +
        'of an HTML attribute if the surrounding context is not otherwise protected. It was not possible to ' +
        'confirm full HTML injection, so this needs manual review of the exact reflection context.',
      remediation:
        'Encode double-quotes (and \'&\', \'<\', \'>\') when reflecting input into attribute values, and quote ' +
        'all attributes. Verify the reflection point by hand.',
      evidence: `${describePoint(point)}\nUnescaped quote reflected next to marker: ${rawAttr}…`,
      references: [REF.owaspCheatSheets],
    };
  }

  return null;
}

function testSqli(point, baseline, probeResp) {
  if (!probeResp) return null;
  const body = probeResp.body || '';
  const baseBody = baseline?.body || '';

  for (const signature of SQL_ERROR_SIGNATURES) {
    if (signature.test(body) && !signature.test(baseBody)) {
      const match = body.match(signature);
      return {
        severity: 'high',
        title: 'SQL injection (database error triggered by a single quote)',
        confidence: 'high',
        impact:
          'Adding a single quote to this parameter produced a database error that the baseline request did ' +
          'not. That means the input reaches a SQL query unsanitised, which is the precondition for SQL ' +
          'injection: an attacker can read or modify arbitrary data in the database, and in many setups ' +
          'escalate to the host. This is among the most serious flaws a web application can have.',
        remediation:
          'Use parameterised queries (prepared statements) for every database call — never build SQL by ' +
          'concatenating input. Most frameworks and ORMs do this by default; the vulnerable code is almost ' +
          'always a hand-built query string. Fix the query, do not merely filter the quote.',
        evidence:
          `${describePoint(point)}\nInjected a single quote; response revealed a database error:\n` +
          `  ${(match?.[0] || '').slice(0, 160)}`,
        references: [REF.owaspTop10, REF.owaspCheatSheets],
      };
    }
  }
  return null;
}

function testSsti(point, baseline, probeResp, payloadForm) {
  if (!probeResp) return null;
  const body = probeResp.body || '';
  const baseBody = baseline?.body || '';
  if (body.includes(SSTI_PRODUCT) && !baseBody.includes(SSTI_PRODUCT)) {
    return {
      severity: 'high',
      title: 'Server-side template injection',
      confidence: 'high',
      impact:
        'A template expression sent in this parameter was evaluated by the server — the arithmetic came back ' +
        'as its computed result. Server-side template injection frequently escalates to remote code execution, ' +
        'because template engines expose language internals to expressions an attacker controls.',
      remediation:
        'Never pass user input into a template as template source. Render fixed templates and pass user input ' +
        'strictly as data (context variables). If dynamic templates are unavoidable, use a sandboxed engine ' +
        'and an allowlist of expressions.',
      evidence:
        `${describePoint(point)}\nInjected ${payloadForm} and the server returned the evaluated product ` +
        `${SSTI_PRODUCT}.`,
      references: [REF.owaspTop10, REF.owaspCheatSheets],
    };
  }
  return null;
}

export default {
  id: 'active-injection',
  title: 'Injection (XSS, SQLi, SSTI)',
  description: 'Actively probes input for reflected XSS, SQL injection, and template injection.',
  active: true,

  async run(ctx) {
    const points = ctx.injectionPoints || [];
    if (!points.length) return [];

    const findings = [];
    const limit = Math.min(points.length, ctx.maxInjectionPoints ?? 25);
    const seenTitles = new Set();

    for (let i = 0; i < limit; i += 1) {
      if (ctx.budget.remaining <= 4 || ctx.signal?.aborted) break;
      const point = points[i];

      const baseline = await baselineFor(point, ctx);

      // One combined XSS/SQLi probe: a marker carrying breakout characters and a
      // single quote exercises both reflection and the SQL parser at once.
      const token = marker();
      const combined = await probe(point, `${token}<svg "'`, ctx);

      const xss = testXss(point, baseline, combined, token);
      if (xss && !seenTitles.has(xss.title + point.param)) {
        seenTitles.add(xss.title + point.param);
        findings.push(createFinding({ check: 'active-injection', target: point.action, ...xss }));
      }

      const sqli = testSqli(point, baseline, combined);
      if (sqli) {
        findings.push(createFinding({ check: 'active-injection', target: point.action, ...sqli }));
      }

      // SSTI needs its own payloads; stop at the first engine that evaluates.
      for (const form of SSTI_PAYLOADS) {
        if (ctx.budget.remaining <= 4) break;
        const token2 = marker();
        const payload = form(token2);
        const resp = await probe(point, payload, ctx);
        const ssti = testSsti(point, baseline, resp, payload.replace(token2, ''));
        if (ssti) {
          findings.push(createFinding({ check: 'active-injection', target: point.action, ...ssti }));
          break;
        }
      }
    }

    return findings;
  },
};
