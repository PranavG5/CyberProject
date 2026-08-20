/**
 * Information disclosure checks.
 *
 * Individually these findings are rarely exploitable, which is why they are
 * mostly Low and Informational. Their value is cumulative: precise version
 * banners turn "find a vulnerability" into "look up this version in a CVE
 * database", and a leaked stack trace hands over file paths and library
 * versions for free.
 */

import { createFinding, REF } from '../lib/findings.js';
import { headerValue, isHtml } from '../lib/parse.js';

/** Headers that advertise the technology stack. */
const BANNER_HEADERS = [
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-aspnetmvc-version',
  'x-generator',
  'x-drupal-cache',
  'x-runtime',
  'x-version',
  'x-backend-server',
  'x-served-by',
  'x-application-context',
];

/** A version number attached to a product name is the part that matters. */
const VERSION_PATTERN = /\b\d+\.\d+(\.\d+)?\b/;

/** Signatures of framework error pages leaking into a production response. */
const STACK_TRACE_SIGNATURES = [
  { pattern: /Traceback \(most recent call last\)/, tech: 'Python' },
  { pattern: /\bat [\w$.]+\([\w$.]+\.java:\d+\)/, tech: 'Java' },
  { pattern: /^\s*at\s+[\w$.<>]+\s+\(.*:\d+:\d+\)$/m, tech: 'Node.js' },
  { pattern: /Fatal error<\/b>:|PHP (Warning|Notice|Fatal error|Parse error)/i, tech: 'PHP' },
  { pattern: /<b>Warning<\/b>:\s+\w+\(\)/i, tech: 'PHP' },
  { pattern: /System\.(NullReference|Argument|InvalidOperation)Exception/, tech: '.NET' },
  { pattern: /ActiveRecord::|ActionController::|\bRAILS_ROOT\b/, tech: 'Ruby on Rails' },
  { pattern: /org\.springframework\.\w+/, tech: 'Spring' },
  { pattern: /Microsoft OLE DB Provider|ODBC (SQL Server|Driver)/i, tech: 'Database driver' },
  { pattern: /You have an error in your SQL syntax/i, tech: 'MySQL' },
  { pattern: /Werkzeug Debugger|The console is locked/, tech: 'Flask/Werkzeug debugger' },
  { pattern: /Whoops, looks like something went wrong/, tech: 'Laravel debug page' },
  { pattern: /DEBUG\s*=\s*True|Django Version:/, tech: 'Django debug page' },
];

/** Filesystem paths in a response body reveal server layout. */
const PATH_PATTERNS = [
  /\/(home|Users)\/[A-Za-z0-9._-]+\/[A-Za-z0-9._/-]{4,}/g,
  /\/var\/www\/[A-Za-z0-9._/-]{3,}/g,
  /[A-Z]:\\(Users|inetpub|wwwroot)\\[A-Za-z0-9._\\-]{3,}/g,
];

/** Private addresses appearing in a public response leak internal topology. */
const INTERNAL_IP_PATTERN =
  /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g;

/** Keywords that make an HTML comment worth a human look. */
const RISKY_COMMENT_PATTERN =
  /\b(todo|fixme|hack|xxx|password|passwd|secret|api[_-]?key|apikey|token|credential|backdoor|remove before|do not deploy|internal only|debug)\b/i;

function checkBanners(response, findings) {
  const disclosed = [];
  for (const name of BANNER_HEADERS) {
    const value = headerValue(response.headers, name);
    if (value) disclosed.push({ name, value });
  }
  if (!disclosed.length) return;

  const versioned = disclosed.filter((entry) => VERSION_PATTERN.test(entry.value));

  if (versioned.length) {
    findings.push(
      createFinding({
        check: 'information-disclosure',
        title: 'Response headers disclose exact software versions',
        severity: 'low',
        impact:
          'Precise version numbers let an attacker skip reconnaissance entirely. Instead of probing for what ' +
          'you run, they look your versions up in a vulnerability database and go straight to a known exploit ' +
          'if one exists. This does not create a vulnerability, but it shortens the time between a CVE being ' +
          'published and your server being targeted.',
        remediation:
          'Suppress or genericize these headers at the edge.\n\n' +
          '  nginx:      server_tokens off;\n' +
          '  Apache:     ServerTokens Prod  /  ServerSignature Off\n' +
          '  Express:    app.disable("x-powered-by")\n' +
          '  ASP.NET:    remove the X-AspNet-Version and X-Powered-By headers in web.config\n\n' +
          'A reverse proxy or CDN can strip them centrally if the origin is hard to change.',
        evidence: versioned.map((entry) => `${entry.name}: ${entry.value}`).join('\n'),
        references: [REF.owaspMisconfig, REF.owaspSecureHeaders],
        confidence: 'high',
      }),
    );
  }

  const unversioned = disclosed.filter((entry) => !VERSION_PATTERN.test(entry.value));
  if (unversioned.length) {
    findings.push(
      createFinding({
        check: 'information-disclosure',
        title: 'Response headers identify the server technology',
        severity: 'info',
        impact:
          'These headers name the software stack without giving a version. That is far less useful to an ' +
          'attacker than a version number, but it still narrows down which families of attack are worth trying.',
        remediation:
          'Removing them is a small hardening win. Weigh it against the debugging convenience they provide; ' +
          'many teams reasonably keep a generic Server header.',
        evidence: unversioned.map((entry) => `${entry.name}: ${entry.value}`).join('\n'),
        references: [REF.owaspMisconfig],
        confidence: 'high',
      }),
    );
  }
}

function checkStackTraces(response, findings) {
  const body = response.body || '';
  if (!body) return;

  const matched = STACK_TRACE_SIGNATURES.filter((sig) => sig.pattern.test(body));
  if (!matched.length) return;

  const excerpt = matched
    .map((sig) => {
      const match = body.match(sig.pattern);
      return match ? `[${sig.tech}] ${match[0].slice(0, 160)}` : null;
    })
    .filter(Boolean)
    .join('\n');

  findings.push(
    createFinding({
      check: 'information-disclosure',
      title: 'Response body contains a debug output or stack trace',
      severity: 'high',
      impact:
        'A stack trace or framework debug page exposes internal file paths, library versions, and often ' +
        'fragments of source code or SQL. Interactive debuggers such as the Werkzeug console go further and ' +
        'can allow arbitrary code execution against the server. This is one of the few passive findings that ' +
        'can be directly and immediately damaging.',
      remediation:
        'Turn debug mode off in the production environment (DEBUG=False in Django, APP_DEBUG=false in ' +
        'Laravel, NODE_ENV=production, customErrors mode="On" in ASP.NET). Return a generic error page to ' +
        'users and send the real detail to your logging system instead.',
      evidence: excerpt,
      references: [REF.owaspErrorHandling, REF.owaspMisconfig],
      confidence: 'medium',
    }),
  );
}

function checkInternalPaths(response, findings) {
  const body = response.body || '';
  const hits = new Set();
  for (const pattern of PATH_PATTERNS) {
    for (const match of body.matchAll(pattern)) {
      hits.add(match[0]);
      if (hits.size >= 8) break;
    }
  }
  if (!hits.size) return;

  findings.push(
    createFinding({
      check: 'information-disclosure',
      title: 'Response body exposes server filesystem paths',
      severity: 'low',
      impact:
        'Absolute paths reveal the operating system, the deployment layout, and often the account name the ' +
        'application runs under. That information makes subsequent attacks — path traversal, log poisoning, ' +
        'crafting a file upload target — considerably easier to aim.',
      remediation:
        'Find the source of the leak (usually an error handler, a source map, or a build artifact) and strip ' +
        'absolute paths from anything served to clients.',
      evidence: [...hits].join('\n'),
      references: [REF.owaspErrorHandling, REF.owaspMisconfig],
      confidence: 'medium',
    }),
  );
}

function checkInternalIps(response, findings) {
  const haystack = `${JSON.stringify(response.headers)}\n${response.body || ''}`;
  const hits = new Set();
  for (const match of haystack.matchAll(INTERNAL_IP_PATTERN)) {
    hits.add(match[0]);
    if (hits.size >= 10) break;
  }
  if (!hits.size) return;

  findings.push(
    createFinding({
      check: 'information-disclosure',
      title: 'Internal IP addresses disclosed in the response',
      severity: 'low',
      impact:
        'Private-range addresses map out the internal network behind the public site: subnet layout, load ' +
        'balancer pools, backend service hosts. That is a head start for anyone who later gains a foothold, ' +
        'and it is useful for aiming a server-side request forgery attempt.',
      remediation:
        'Strip internal addresses from proxy headers (X-Forwarded-For chains, X-Backend-Server) before they ' +
        'reach the client, and remove them from error output and HTML comments.',
      evidence: [...hits].join('\n'),
      references: [REF.owaspMisconfig],
      confidence: 'medium',
    }),
  );
}

function checkComments(response, findings) {
  if (!isHtml(response)) return;
  const body = response.body || '';
  const flagged = [];

  for (const match of body.matchAll(/<!--([\s\S]{0,400}?)-->/g)) {
    const comment = match[1].trim();
    if (!comment) continue;
    // Conditional comments and templating markers are noise, not secrets.
    if (/^\[if\s|^\/?\s*(google|facebook|begin|end|\/)/i.test(comment)) continue;
    if (RISKY_COMMENT_PATTERN.test(comment)) {
      flagged.push(comment.replace(/\s+/g, ' ').slice(0, 180));
    }
    if (flagged.length >= 6) break;
  }
  if (!flagged.length) return;

  findings.push(
    createFinding({
      check: 'information-disclosure',
      title: 'HTML comments contain potentially sensitive notes',
      severity: 'low',
      impact:
        'Comments are delivered to every visitor. Developer notes left in markup have historically exposed ' +
        'credentials, internal hostnames, disabled security controls, and descriptions of unfinished ' +
        'functionality that is still reachable.',
      remediation:
        'Strip comments from production HTML in your build pipeline, and review these specific ones now to ' +
        'confirm none contains a real credential. Rotate anything that turns out to be live.',
      evidence: flagged.join('\n---\n'),
      references: [REF.owaspMisconfig, REF.owaspCheatSheets],
      confidence: 'low',
    }),
  );
}

function checkSourceMaps(response, findings) {
  const body = response.body || '';
  const header = headerValue(response.headers, 'sourcemap') || headerValue(response.headers, 'x-sourcemap');
  const inline = body.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/);
  if (!header && !inline) return;

  findings.push(
    createFinding({
      check: 'information-disclosure',
      title: 'Source maps are referenced from production assets',
      severity: 'info',
      impact:
        'A published source map lets anyone reconstruct your original, unminified source — including comments, ' +
        'internal API routes, and occasionally keys that were assumed hidden by minification.',
      remediation:
        'If the maps are not meant to be public, stop deploying the .map files, or restrict them to ' +
        'authenticated users and upload them to your error-tracking service instead.',
      evidence: header ? `SourceMap: ${header}` : inline[0],
      references: [REF.owaspMisconfig],
      confidence: 'high',
    }),
  );
}

export default {
  id: 'information-disclosure',
  title: 'Information disclosure',
  description: 'Looks for version banners, debug output, and internal details leaking to clients.',

  async run(ctx) {
    const response = ctx.baseline;
    if (!response) return [];

    const findings = [];
    checkBanners(response, findings);
    checkStackTraces(response, findings);
    checkInternalPaths(response, findings);
    checkInternalIps(response, findings);
    checkComments(response, findings);
    checkSourceMaps(response, findings);
    return findings;
  },
};
