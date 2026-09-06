/**
 * Active content discovery — forced browsing / path brute forcing.
 *
 * This is the intrusive counterpart to the passive `exposed-files` check. Rather
 * than requesting only the handful of universally-known secret files, it sweeps
 * a wordlist of paths that attackers routinely brute force with tools like
 * gobuster, ffuf, and dirbuster: admin panels, database front-ends, application
 * management consoles, API and documentation endpoints, source-control metadata,
 * and downloadable backups and archives. Anything that answers is attack surface
 * the site never linked to.
 *
 * It stays firmly detection-grade despite being a brute-force sweep:
 *
 *   - Every request is a plain GET a normal crawler could make; nothing is
 *     exploited, injected, or downloaded beyond the bytes needed to fingerprint.
 *   - The sweep is bounded by the shared request budget and by
 *     `config.active.maxProbePaths`, and spaced by the rate limiter, so it never
 *     becomes a flood.
 *   - Like `exposed-files`, it first calibrates against a path that cannot exist
 *     and requires each hit to *look like the thing it claims to be* before
 *     reporting it. A single-page app that answers every path with 200 does not
 *     produce a wall of false positives.
 */

import crypto from 'node:crypto';

import { createFinding, REF } from '../../lib/findings.js';
import { tryFetch } from '../../lib/http-client.js';
import { contentType } from '../../lib/parse.js';

const looksLikeHtml = (body) => /<(!doctype|html|head|body)\b/i.test(body.slice(0, 500));

/**
 * A downloadable archive, judged by content-type or by the file's own magic
 * bytes. The response body reaches us utf8-decoded, so only ASCII-safe magic
 * prefixes survive intact (zip's PK\x03\x04, Rar!, BZh); everything else is
 * recognised by its content-type, which is the reliable signal in practice.
 */
function isArchive(body, response) {
  const type = contentType(response.headers) || '';
  if (/(zip|gzip|x-tar|x-7z|x-rar|x-bzip2|octet-stream)/.test(type)) return !looksLikeHtml(body);
  if (looksLikeHtml(body)) return false;
  if (body.startsWith('PK\x03\x04') || body.startsWith('PK\x05\x06')) return true; // zip
  if (body.startsWith('Rar!')) return true; // rar
  if (body.startsWith('BZh')) return true; // bzip2
  return false;
}

/** A SQL dump: recognisable statements, and not an HTML page that mentions SQL. */
function isSqlDump(body) {
  if (looksLikeHtml(body)) return false;
  return /(CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS|-- MySQL dump|PostgreSQL database dump|-- Dumping data for table)/i.test(
    body,
  );
}

const isEnvFile = (body) =>
  /^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(body) && !looksLikeHtml(body);

/**
 * The wordlist. Deliberately curated rather than exhaustive: each entry carries
 * a `validate` that confirms the response really is the resource named, which is
 * what keeps a brute-force sweep from turning into a page of guesses. Paths that
 * `exposed-files` already covers (.env, .git/HEAD, .aws/credentials, …) are left
 * out so the two checks do not report the same thing twice.
 *
 * `statuses` lists the response codes that count as "present" for that entry —
 * management consoles are worth reporting when they answer 401/403, because that
 * still confirms the interface is reachable and merely asks for a password.
 */
const PROBES = [
  // --- Database and app-management front-ends: direct routes to the data/host.
  {
    path: '/phpmyadmin/',
    category: 'admin',
    title: 'phpMyAdmin database console is reachable',
    severity: 'high',
    statuses: [200, 401, 403],
    validate: (body) => /phpmyadmin|pmahomme|pma_|set_session|token_mismatch/i.test(body),
    impact:
      'phpMyAdmin is a full web front-end to the database. Exposed to the internet it is a direct route to ' +
      'every record you store: attackers brute-force or credential-stuff its login, exploit its own frequent ' +
      'CVEs, and where it is reachable at all it advertises the exact database software and version.',
    remediation:
      'Do not expose database admin tools to the internet. Bind them to localhost and reach them over an SSH ' +
      'tunnel or VPN, or restrict by source IP and put them behind separate authentication. Keep phpMyAdmin ' +
      'patched.',
  },
  {
    path: '/adminer.php',
    category: 'admin',
    title: 'Adminer database console is reachable',
    severity: 'high',
    statuses: [200],
    validate: (body) => /Adminer|Login\s*-\s*Adminer|adminer\.org/i.test(body),
    impact:
      'Adminer is a single-file database manager. Reachable from the internet it is a login away from full ' +
      'read/write access to the database, and several Adminer versions can be abused to read local files or ' +
      'connect to an attacker-controlled server.',
    remediation:
      'Remove Adminer from the web root when it is not in active use, and never leave it publicly reachable. ' +
      'Restrict it to localhost or a trusted source IP and keep it updated.',
  },
  {
    path: '/manager/html',
    category: 'admin',
    title: 'Apache Tomcat Manager is reachable',
    severity: 'high',
    statuses: [200, 401, 403],
    validate: (body, response) =>
      /Tomcat|Manager Application|\/manager\/html/i.test(body) ||
      /realm|tomcat/i.test(String(response.headers['www-authenticate'] || '')),
    impact:
      'The Tomcat Manager deploys and undeploys applications. If its credentials are weak or default, an ' +
      'attacker deploys a WAR web shell through it and runs code on the server — one of the most common ways ' +
      'Java servers are taken over.',
    remediation:
      'Do not expose the Manager to the internet. Restrict it by IP, remove default/weak accounts from ' +
      'tomcat-users.xml, and give it a strong unique password if it must exist at all.',
  },
  {
    path: '/actuator',
    category: 'api',
    title: 'Spring Boot Actuator base endpoint is reachable',
    severity: 'medium',
    statuses: [200],
    validate: (body) => /"_links"|"health"|"actuator"/i.test(body) && notHtml(body),
    impact:
      'The Actuator index lists the management endpoints a Spring Boot app exposes. From here attackers look ' +
      'for /env and /configprops (which leak credentials), /heapdump (which can contain session tokens), and ' +
      '/jolokia (which has been chained to remote code execution).',
    remediation:
      'Expose only the health endpoint publicly (management.endpoints.web.exposure.include=health) and secure ' +
      'the rest behind authentication on an internal management port.',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  },

  // --- API surface and interactive docs: attack-surface disclosure.
  {
    path: '/swagger-ui/',
    category: 'api',
    title: 'Swagger UI API explorer is exposed',
    severity: 'low',
    statuses: [200],
    validate: (body) => /Swagger UI|swagger-ui/i.test(body),
    impact:
      'Swagger UI documents and lets a visitor call every API endpoint interactively. It hands an attacker a ' +
      'complete, machine-readable map of the API — parameters, auth requirements, and internal operations — ' +
      'which is exactly the reconnaissance they would otherwise have to piece together by hand.',
    remediation:
      'Do not ship interactive API docs to production, or place them behind authentication. Expose the schema ' +
      'only to internal networks and developers.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/openapi.json',
    category: 'api',
    title: 'OpenAPI specification is publicly readable',
    severity: 'low',
    statuses: [200],
    validate: (body) => /"openapi"\s*:|"swagger"\s*:/i.test(body) && notHtml(body),
    impact:
      'The OpenAPI/Swagger schema is a full inventory of the API: paths, parameters, and which routes expect ' +
      'authentication. Attackers load it straight into tooling to enumerate and fuzz every endpoint.',
    remediation:
      'Restrict the schema to internal use or require authentication to fetch it. If it must be public, make ' +
      'sure it does not describe internal or admin-only routes.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/graphql',
    category: 'api',
    title: 'GraphQL endpoint is reachable (introspection may be enabled)',
    severity: 'low',
    statuses: [200, 400, 405],
    validate: (body) =>
      /"data"\s*:|"errors"\s*:\s*\[|GraphiQL|graphql-playground|Must provide query string/i.test(body),
    impact:
      'A reachable GraphQL endpoint with introspection on lets an attacker download the entire schema — every ' +
      'type, field, and mutation, including ones not used by the public UI. That map is the starting point for ' +
      'finding over-permissive queries, and GraphQL is also a common target for nested-query resource-exhaustion.',
    remediation:
      'Disable introspection in production, enforce authorization on every resolver (not just the HTTP layer), ' +
      'and add query depth/complexity limits to blunt abusive queries.',
    references: [REF.owaspMisconfig, REF.owaspAccessControl],
  },
  {
    path: '/metrics',
    category: 'api',
    title: 'Prometheus metrics endpoint is exposed',
    severity: 'low',
    statuses: [200],
    validate: (body) => /^#\s*(HELP|TYPE)\s/m.test(body) && !looksLikeHtml(body),
    impact:
      'A Prometheus /metrics endpoint leaks operational internals: route names, traffic volumes, error rates, ' +
      'build versions, and sometimes hostnames. It is reconnaissance material and can reveal when the ' +
      'application is under stress or which endpoints exist.',
    remediation:
      'Serve metrics on an internal-only port or path, restricted by network policy or authentication, rather ' +
      'than from the public application.',
    references: [REF.owaspMisconfig],
  },

  // --- Source control and editor metadata: source and secret disclosure.
  {
    path: '/.svn/entries',
    category: 'source',
    title: 'Subversion metadata (.svn) is exposed',
    severity: 'high',
    statuses: [200],
    validate: (body) => /^\d+\s*$/m.test(body.trim().split('\n')[0] || '') || /svn:|dir\n/i.test(body),
    impact:
      'An exposed .svn directory lets an attacker reconstruct your source code, and with it any secrets ' +
      'committed to the repository. Automated tools rebuild the working copy from these metadata files.',
    remediation:
      'Deny access to .svn at the web server and deploy exported build artifacts rather than a working copy so ' +
      'the metadata never reaches production. Audit the recovered source for committed secrets and rotate them.',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  },
  {
    path: '/.hg/requires',
    category: 'source',
    title: 'Mercurial metadata (.hg) is exposed',
    severity: 'high',
    statuses: [200],
    validate: (body) => /^(revlogv1|dotencode|store|fncache|generaldelta)/im.test(body),
    impact:
      'An exposed .hg directory allows reconstruction of the source repository and its history, including any ' +
      'secrets that were ever committed.',
    remediation:
      'Block access to .hg at the web server and deploy build output instead of a repository checkout. Rotate ' +
      'any secret recoverable from the history.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/.vscode/sftp.json',
    category: 'source',
    title: 'VS Code SFTP deployment config is publicly readable',
    severity: 'high',
    statuses: [200],
    validate: (body) => /"host"\s*:|"username"\s*:|"password"\s*:|"privateKeyPath"\s*:/i.test(body),
    impact:
      'The VS Code SFTP extension stores deployment targets — host, username, and frequently the password or a ' +
      'path to a private key — in this file. Exposed, it hands an attacker direct file-transfer credentials to ' +
      'the server.',
    remediation:
      'Remove the .vscode directory from the web root, add it to deployment excludes, and rotate any credential ' +
      'the file contained.',
    references: [REF.owaspMisconfig],
  },

  // --- Backups and archives: whole-application or whole-database exposure.
  ...['/backup.zip', '/backup.tar.gz', '/site.zip', '/www.zip', '/web.zip', '/html.zip', '/public_html.zip', '/release.zip'].map(
    (path) => ({
      path,
      category: 'backup',
      title: `Downloadable site archive (${path}) is publicly accessible`,
      severity: 'high',
      statuses: [200],
      validate: (body, response) => isArchive(body, response),
      impact:
        'A downloadable archive of the site is a complete copy of the application: source code, configuration, ' +
        'and any credentials committed alongside it. Attackers guess these exact names as a matter of routine, ' +
        'download the archive, and read the source offline for secrets and further vulnerabilities.',
      remediation:
        'Delete the archive from the web root and check access logs to see whether it was downloaded. Never ' +
        'create build or backup archives inside the served directory; write them somewhere the web server ' +
        'cannot reach.',
      references: [REF.owaspMisconfig, REF.owaspTop10],
    }),
  ),
  ...['/dump.sql', '/database.sql', '/db.sql', '/data.sql', '/mysql.sql'].map((path) => ({
    path,
    category: 'backup',
    title: `Database dump (${path}) is publicly downloadable`,
    severity: 'critical',
    statuses: [200],
    validate: (body) => isSqlDump(body),
    impact:
      'A downloadable SQL dump is your entire database in a file: user accounts, password hashes, personal ' +
      'data, and everything else you store. It is a data breach that is already available to anyone who ' +
      'requests the URL, with disclosure obligations under GDPR and similar law.',
    remediation:
      'Remove the dump now and review access logs to determine whether it was taken. Store database backups ' +
      'outside the web root in access-controlled storage, and treat this as an incident: assess disclosure ' +
      'duties and force a password reset if hashes were exposed.',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  })),

  // --- Environment-file variants beyond the ones exposed-files already covers.
  ...['/.env.local', '/.env.dev', '/.env.development', '/.env.production', '/.env.prod', '/.env.staging'].map((path) => ({
    path,
    category: 'secret',
    title: `Environment file (${path}) is publicly readable`,
    severity: 'critical',
    statuses: [200],
    validate: (body) => isEnvFile(body),
    impact:
      'Environment files hold the application\'s secrets — database credentials, API keys, signing secrets. ' +
      'Per-environment variants like this one are frequently forgotten by the rules written to protect the ' +
      'main .env, yet they carry the same keys. Anyone who fetches this URL can read or modify the database ' +
      'directly and forge authentication tokens.',
    remediation:
      'Treat every value in the file as compromised and rotate it now. Move the file outside the web root and ' +
      'block dotfiles at the server (nginx: location ~ /\\. { deny all; return 404; }).',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  })),
];

/** A couple of JSON validators guard against an HTML catch-all page matching. */
function notHtml(body) {
  return !looksLikeHtml(body);
}

/** Build a fingerprint of how the server answers a path that cannot exist. */
async function calibrate(ctx, origin) {
  const nonce = crypto.randomBytes(8).toString('hex');
  const response = await tryFetch(`${origin}/sentinel-forced-browse-${nonce}/`, ctx, {});
  if (!response) return { status: null, softNotFound: false, length: 0, sample: '' };
  return {
    status: response.status,
    length: response.bodyBytes,
    softNotFound: response.status >= 200 && response.status < 300,
    // A server that blanket-denies (401/403 for everything) would make those
    // codes meaningless as a signal, so remember whether it does.
    blanketDenied: response.status === 401 || response.status === 403,
    sample: (response.body || '').slice(0, 400),
  };
}

/** Decide whether a probe response is a genuine hit or the site's catch-all. */
function isPresent(response, probe, calibration) {
  if (!response) return false;
  const statuses = probe.statuses || [200];
  if (!statuses.includes(response.status)) return false;

  // A 401/403 only means "present" when the server does not answer everything
  // that way; otherwise it is noise from a blanket deny.
  if ((response.status === 401 || response.status === 403) && calibration.blanketDenied) return false;
  if (response.status === 401 || response.status === 403) return true;

  // For 2xx hits on a soft-404 server, require the body to differ from the
  // catch-all page before believing the resource is real.
  if (response.status >= 200 && response.status < 300 && calibration.softNotFound) {
    const sizeDelta = Math.abs(response.bodyBytes - (calibration.length ?? 0));
    const relativeDelta = calibration.length ? sizeDelta / calibration.length : 1;
    if (relativeDelta < 0.1) return false;
    if (calibration.sample && (response.body || '').slice(0, 400) === calibration.sample) return false;
  }
  return true;
}

export default {
  id: 'active-content-discovery',
  title: 'Content discovery (path brute forcing)',
  description:
    'Brute forces a wordlist of unlinked admin, API, source-control, and backup paths (forced browsing).',
  active: true,

  async run(ctx) {
    const findings = [];
    const origin = new URL(ctx.baseline?.finalUrl || ctx.target.url.toString()).origin;

    const calibration = await calibrate(ctx, origin);

    const limit = Math.min(PROBES.length, ctx.maxProbePaths ?? 150);
    for (let i = 0; i < limit; i += 1) {
      if (ctx.budget.remaining <= 3 || ctx.signal?.aborted) break;
      const probe = PROBES[i];

      const response = await tryFetch(`${origin}${probe.path}`, ctx, { followRedirects: false });
      if (!isPresent(response, probe, calibration)) continue;
      if (probe.validate && !probe.validate(response.body || '', response)) continue;

      const gated = response.status === 401 || response.status === 403;
      findings.push(
        createFinding({
          check: 'active-content-discovery',
          title: gated ? `${probe.title} (responds ${response.status})` : probe.title,
          // A resource that answers 401/403 is present but asks for a password:
          // report it, but one notch softer than a wide-open one.
          severity: gated ? softenSeverity(probe.severity) : probe.severity,
          confidence: gated ? 'medium' : 'high',
          impact: probe.impact,
          remediation: probe.remediation,
          evidence:
            `Forced-browse GET ${origin}${probe.path} -> ${response.status} ` +
            `(${response.bodyBytes} bytes, ${contentType(response.headers) || 'no content-type'})` +
            (gated ? '\nThe endpoint exists and challenged for credentials rather than returning 404.' : ''),
          references: probe.references || [REF.owaspForcedBrowsing, REF.owaspMisconfig],
          target: `${origin}${probe.path}`,
        }),
      );
    }

    return findings;
  },
};

/** Drop a finding one severity level; used when a hit is behind an auth prompt. */
function softenSeverity(severity) {
  const ladder = ['critical', 'high', 'medium', 'low', 'info'];
  const idx = ladder.indexOf(severity);
  return idx === -1 || idx === ladder.length - 1 ? severity : ladder[idx + 1];
}
