/**
 * Exposed sensitive file checks.
 *
 * Requests a curated list of well-known paths with plain GETs. Nothing here is
 * an attack: these are the same requests any crawler makes, and a correctly
 * configured server answers all of them with 404. No path traversal, no
 * guessing of application-specific names, no brute forcing.
 *
 * The hard part is not finding the files, it is not crying wolf. Single-page
 * applications commonly answer every unknown path with 200 and their index
 * page, so the check first calibrates against a path that cannot exist and
 * then requires each hit to actually look like the file it claims to be.
 */

import crypto from 'node:crypto';

import { createFinding, REF } from '../lib/findings.js';
import { tryFetch } from '../lib/http-client.js';
import { contentType } from '../lib/parse.js';

const looksLikeHtml = (body) => /<(!doctype|html|head|body)\b/i.test(body.slice(0, 500));

/**
 * The probe list. `validate` must confirm the body really is the file in
 * question; returning false suppresses the finding entirely.
 */
const PROBES = [
  {
    path: '/.env',
    title: 'Environment file (.env) is publicly readable',
    severity: 'critical',
    validate: (body) => /^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(body) && !looksLikeHtml(body),
    impact:
      'A .env file holds the application\'s secrets: database credentials, API keys, signing secrets, mail ' +
      'passwords. Anyone who fetches this URL has everything needed to read or modify the database directly ' +
      'and to forge authentication tokens. This is a complete compromise of the application, and it requires ' +
      'no skill to exploit — only the URL.',
    remediation:
      'Treat every value in that file as compromised and rotate all of them now, starting with database ' +
      'credentials and signing keys. Then move the file outside the web root and block dotfiles at the ' +
      'server:\n\n' +
      '  nginx:  location ~ /\\. { deny all; return 404; }\n' +
      '  Apache: <FilesMatch "^\\."> Require all denied </FilesMatch>\n\n' +
      'Check your access logs for prior requests to this path to gauge whether it was already found.',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  },
  {
    path: '/.git/HEAD',
    title: 'Git repository is exposed (.git directory readable)',
    severity: 'critical',
    validate: (body) => /^ref:\s+refs\//m.test(body) || /^[0-9a-f]{40}\s*$/m.test(body.trim()),
    impact:
      'An exposed .git directory lets anyone reconstruct your entire source repository, including its full ' +
      'history. Deleted secrets stay in that history: credentials that were committed once and "removed" in a ' +
      'later commit are still retrievable. Off-the-shelf tools download and rebuild the whole repository ' +
      'automatically from this one file.',
    remediation:
      'Block access to .git immediately, then audit the repository history for committed secrets (git-secrets ' +
      'or trufflehog) and rotate anything you find. Deploy build artifacts rather than a working copy so the ' +
      'directory never reaches the server:\n\n' +
      '  nginx:  location ~ /\\.git { deny all; return 404; }',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  },
  {
    path: '/.git/config',
    title: 'Git configuration file is publicly readable',
    severity: 'high',
    validate: (body) => /\[core\]|\[remote\s+"/.test(body),
    impact:
      'The Git config names your remote repository URLs and sometimes embeds credentials in them. It also ' +
      'confirms the whole .git directory is reachable.',
    remediation: 'Deny access to .git at the web server and redeploy without the repository directory.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/.aws/credentials',
    title: 'AWS credentials file is publicly readable',
    severity: 'critical',
    validate: (body) => /aws_access_key_id\s*=/i.test(body),
    impact:
      'These are long-lived cloud access keys. Whoever has them can act as your AWS account: read every S3 ' +
      'bucket, launch resources at your expense, and potentially escalate to full account control.',
    remediation:
      'Deactivate these keys in the IAM console right now, then delete them and review CloudTrail for use you ' +
      'do not recognise. Move to IAM roles for instances or workloads so long-lived keys never sit on disk.',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  },
  {
    path: '/.ssh/id_rsa',
    title: 'SSH private key is publicly readable',
    severity: 'critical',
    validate: (body) => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(body),
    impact:
      'A private SSH key grants direct shell access to whatever hosts trust it. This is an immediate and ' +
      'complete server compromise.',
    remediation:
      'Remove the key from the web root, revoke it everywhere it is authorized, generate a replacement, and ' +
      'inspect authentication logs for unauthorized logins.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/.htpasswd',
    title: 'Password file (.htpasswd) is publicly readable',
    severity: 'critical',
    validate: (body) => /^[^:\s]+:\$?[\w./$]+$/m.test(body) && !looksLikeHtml(body),
    impact:
      'This file contains usernames and password hashes. Those hashes can be cracked offline at high speed, ' +
      'and any password reused elsewhere extends the breach beyond this site.',
    remediation:
      'Move the file outside the document root, deny access to dotfiles, and reset every password it contains.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/config.json',
    title: 'Application configuration file is publicly readable',
    severity: 'high',
    validate: (body, response) =>
      contentType(response.headers)?.includes('json') &&
      /"(password|passwd|secret|api_?key|token|connection_?string|private_?key)"\s*:/i.test(body),
    impact:
      'A configuration file containing credential-shaped keys is readable by anyone. Depending on what it ' +
      'holds this may expose database access, third-party API keys, or internal service endpoints.',
    remediation:
      'Move configuration outside the web root and load it from environment variables or a secrets manager. ' +
      'Rotate any credential this file exposed.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/appsettings.json',
    title: 'ASP.NET appsettings.json is publicly readable',
    severity: 'high',
    validate: (body) => /"(ConnectionStrings|Logging|AllowedHosts)"\s*:/.test(body),
    impact:
      'appsettings.json typically contains database connection strings and service credentials for .NET ' +
      'applications.',
    remediation:
      'Ensure the file is excluded from published output, and use the Secret Manager or environment variables ' +
      'for sensitive values. Rotate exposed connection strings.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/phpinfo.php',
    title: 'phpinfo() output is publicly accessible',
    severity: 'high',
    validate: (body) => /phpinfo\(\)|PHP Version\s*<\/td>|<title>phpinfo\(\)/i.test(body),
    impact:
      'phpinfo() prints the complete PHP configuration: exact versions, loaded extensions, absolute paths, ' +
      'environment variables (which often include credentials), and the server\'s internal addresses. It is a ' +
      'reconnaissance goldmine and has no place on a production host.',
    remediation: 'Delete the file. If you need the information, generate it locally or via the CLI instead.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/server-status',
    title: 'Apache mod_status page is publicly accessible',
    severity: 'high',
    validate: (body) => /Apache Server Status|<h1>Apache Status/i.test(body),
    impact:
      'The status page lists every request currently being served, including full URLs with query strings and ' +
      'client IP addresses. Session tokens and password-reset links passed in URLs are exposed to anyone ' +
      'watching this page.',
    remediation:
      'Restrict it to localhost:\n\n' +
      '  <Location "/server-status">\n' +
      '    SetHandler server-status\n' +
      '    Require local\n' +
      '  </Location>',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/actuator/env',
    title: 'Spring Boot Actuator environment endpoint is exposed',
    severity: 'critical',
    validate: (body) => /"propertySources"|"activeProfiles"/.test(body),
    impact:
      'The Actuator /env endpoint dumps the application\'s entire configuration, including database passwords ' +
      'and API keys. Paired with other Actuator endpoints such as /heapdump or /jolokia it frequently leads ' +
      'to full remote code execution.',
    remediation:
      'Restrict Actuator exposure to health only and secure the rest behind authentication:\n\n' +
      '  management.endpoints.web.exposure.include=health\n' +
      '  management.endpoint.health.show-details=never\n\n' +
      'Rotate every credential the endpoint exposed.',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  },
  {
    path: '/.DS_Store',
    title: 'macOS .DS_Store file is publicly readable',
    severity: 'low',
    validate: (body) => body.includes('Bud1') || /\x00\x00\x00\x01Bud1/.test(body),
    impact:
      'A .DS_Store file records the names of every file in its directory, including ones not linked from ' +
      'anywhere. Attackers parse it to discover backups, admin pages, and archives they would not otherwise find.',
    remediation:
      'Delete .DS_Store files from the server, add them to .gitignore and your deployment excludes, and block ' +
      'them at the web server.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/.npmrc',
    title: 'npm configuration file is publicly readable',
    severity: 'high',
    validate: (body) => /_auth(Token)?\s*=|registry\s*=/i.test(body),
    impact:
      'An .npmrc frequently contains a registry authentication token. That token can be used to publish ' +
      'packages under your organisation\'s name — a supply-chain foothold affecting everyone who installs them.',
    remediation: 'Remove the file from the web root and revoke the npm token immediately.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/docker-compose.yml',
    title: 'docker-compose.yml is publicly readable',
    severity: 'medium',
    validate: (body) => /^\s*(services|version)\s*:/m.test(body) && /image\s*:/.test(body),
    impact:
      'The compose file maps out your service architecture, internal hostnames, exposed ports, and very often ' +
      'includes environment variables with database passwords in plain text.',
    remediation: 'Remove deployment manifests from the web root; they should never be part of the served directory.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/web.config',
    title: 'IIS web.config is publicly readable',
    severity: 'high',
    validate: (body) => /<configuration[\s>]/.test(body),
    impact:
      'web.config contains connection strings, machine keys, and authentication settings. Exposed machine ' +
      'keys allow forging authentication tokens and can lead to remote code execution via ViewState.',
    remediation:
      'IIS blocks this by default; the fact it is readable suggests a misconfigured handler or a reverse proxy ' +
      'serving files directly. Fix the handler mapping and rotate the machine key and connection strings.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/trace.axd',
    title: 'ASP.NET trace viewer is publicly accessible',
    severity: 'high',
    validate: (body) => /Application Trace|trace\.axd/i.test(body) && !/error/i.test(body.slice(0, 100)),
    impact:
      'The ASP.NET trace handler replays recent requests including headers, cookies, session state, and form ' +
      'values. Session cookies belonging to other users can be read directly from it.',
    remediation: 'Set <trace enabled="false" localOnly="true" /> in web.config and redeploy.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/backup.sql',
    title: 'Database backup file is publicly downloadable',
    severity: 'critical',
    validate: (body) =>
      /(CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS|-- MySQL dump|PostgreSQL database dump)/i.test(body),
    impact:
      'A downloadable database dump is a complete copy of your data: user records, password hashes, personal ' +
      'information, and anything else the application stores. This is a data breach that is already available ' +
      'to anyone who requests the URL, with reporting obligations under GDPR and similar regimes.',
    remediation:
      'Remove the file now and check access logs to determine whether it was downloaded. Store backups outside ' +
      'the web root in access-controlled storage, and treat the exposure as an incident: assess disclosure ' +
      'obligations and force a password reset if credential hashes were included.',
    references: [REF.owaspMisconfig, REF.owaspTop10],
  },
  {
    path: '/.env.backup',
    title: 'Backup of environment file is publicly readable',
    severity: 'critical',
    validate: (body) => /^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(body) && !looksLikeHtml(body),
    impact:
      'Editor and deployment backups of .env carry the same secrets as the original while often escaping the ' +
      'rules written to protect it.',
    remediation: 'Delete the backup, rotate the secrets it contained, and block dotfiles and backup suffixes at the server.',
    references: [REF.owaspMisconfig],
  },
  {
    path: '/crossdomain.xml',
    title: 'Permissive crossdomain.xml policy',
    severity: 'medium',
    validate: (body) => /<allow-access-from\s+domain\s*=\s*["']\*["']/i.test(body),
    impact:
      'A wildcard crossdomain policy lets Flash and legacy PDF clients from any domain read authenticated ' +
      'responses from this server, bypassing the same-origin policy for those clients.',
    remediation: 'Delete crossdomain.xml if nothing needs it, or restrict allow-access-from to specific domains.',
    references: [REF.owaspMisconfig, REF.mdnCors],
  },
];

/** Paths that are informational when present rather than a problem. */
const INFORMATIONAL_PROBES = [
  {
    path: '/.well-known/security.txt',
    expectPresent: true,
    titleMissing: 'No security.txt published',
    severity: 'info',
    impactMissing:
      'security.txt is the standard way to tell a researcher who finds a vulnerability where to report it. ' +
      'Without one, findings tend to go to a support inbox, to social media, or nowhere at all.',
    remediationMissing:
      'Publish /.well-known/security.txt (RFC 9116):\n\n' +
      '  Contact: mailto:security@example.com\n' +
      '  Expires: 2027-01-01T00:00:00.000Z\n' +
      '  Preferred-Languages: en',
    references: [REF.securityTxt],
  },
];

/** Build a fingerprint of how the server answers a path that cannot exist. */
async function calibrateNotFound(ctx, origin) {
  const nonce = crypto.randomBytes(8).toString('hex');
  const response = await tryFetch(`${origin}/sentinel-calibration-${nonce}`, ctx, {});
  if (!response) return { status: null, softNotFound: false };
  return {
    status: response.status,
    length: response.bodyBytes,
    // A 2xx for a path that cannot exist means every probe will "succeed".
    softNotFound: response.status >= 200 && response.status < 300,
    sample: (response.body || '').slice(0, 400),
  };
}

/** Decide whether a probe response is a genuine hit or the site's catch-all. */
function isRealHit(response, calibration) {
  if (!response) return false;
  if (response.status !== 200) return false;
  if (!calibration.softNotFound) return true;

  // The server 200s everything. Require the body to differ meaningfully from
  // the catch-all page before believing the file is real.
  const sizeDelta = Math.abs(response.bodyBytes - (calibration.length ?? 0));
  const relativeDelta = calibration.length ? sizeDelta / calibration.length : 1;
  if (relativeDelta < 0.1) return false;
  if (calibration.sample && (response.body || '').slice(0, 400) === calibration.sample) return false;
  return true;
}

async function checkRobots(ctx, origin, findings) {
  const response = await tryFetch(`${origin}/robots.txt`, ctx, {});
  if (!response || response.status !== 200) return;
  const body = response.body || '';
  if (looksLikeHtml(body)) return;

  const disallowed = [...body.matchAll(/^\s*Disallow:\s*(\S+)/gim)].map((match) => match[1]);
  const interesting = disallowed.filter((path) =>
    /admin|backup|private|internal|secret|config|db|database|sql|test|staging|dev|api\/v|phpmyadmin|wp-admin|\.git|old|tmp/i.test(
      path,
    ),
  );

  if (interesting.length) {
    findings.push(
      createFinding({
        check: 'exposed-files',
        title: 'robots.txt lists sensitive-looking paths',
        severity: 'info',
        impact:
          'robots.txt is public by design and is one of the first files an attacker reads. Listing a path here ' +
          'does not protect it — it advertises it. Entries naming admin panels, backups, or internal tools ' +
          'point straight at the things you would rather nobody looked for.',
        remediation:
          'robots.txt is a crawler hint, never an access control. Put real authentication in front of anything ' +
          'sensitive, then remove the specific entries from robots.txt (or use a broad prefix that does not ' +
          'name individual tools).',
        evidence: interesting.slice(0, 15).map((path) => `Disallow: ${path}`).join('\n'),
        references: [REF.robotsSpec, REF.owaspMisconfig],
        confidence: 'high',
      }),
    );
  }
}

export default {
  id: 'exposed-files',
  title: 'Exposed sensitive files',
  description: 'Requests well-known paths that should never be publicly readable.',

  async run(ctx) {
    const findings = [];
    const origin = new URL(ctx.baseline?.finalUrl || ctx.target.url.toString()).origin;

    const calibration = await calibrateNotFound(ctx, origin);
    if (calibration.softNotFound) {
      findings.push(
        createFinding({
          check: 'exposed-files',
          title: 'Server returns HTTP 200 for paths that do not exist',
          severity: 'info',
          impact:
            'A request for a randomly generated, non-existent path was answered with a success status instead ' +
            'of 404. This is normal for single-page applications, but it means automated tools (including this ' +
            'one) cannot reliably distinguish a real file from the catch-all page, and it can hide genuinely ' +
            'broken links from monitoring.',
          remediation:
            'Return a real 404 status for unknown paths, even when serving an HTML shell. The response body ' +
            'can stay the same; only the status code needs to be correct.',
          evidence: `GET ${origin}/sentinel-calibration-… returned ${calibration.status}`,
          references: [REF.owaspMisconfig],
          confidence: 'high',
        }),
      );
    }

    for (const probe of PROBES) {
      if (ctx.budget.remaining <= 3) break; // Leave room for other checks.
      const response = await tryFetch(`${origin}${probe.path}`, ctx, {});
      if (!isRealHit(response, calibration)) continue;

      const body = response.body || '';
      if (probe.validate && !probe.validate(body, response)) continue;

      findings.push(
        createFinding({
          check: 'exposed-files',
          title: probe.title,
          severity: probe.severity,
          impact: probe.impact,
          remediation: probe.remediation,
          evidence:
            `GET ${origin}${probe.path} -> ${response.status} (${response.bodyBytes} bytes)\n\n` +
            `First bytes of the response:\n${redact(body.slice(0, 240))}`,
          references: probe.references,
          confidence: 'high',
          target: `${origin}${probe.path}`,
        }),
      );
    }

    for (const probe of INFORMATIONAL_PROBES) {
      if (ctx.budget.remaining <= 2) break;
      const response = await tryFetch(`${origin}${probe.path}`, ctx, {});
      const present = response?.status === 200 && !looksLikeHtml(response.body || '');
      if (probe.expectPresent && !present) {
        findings.push(
          createFinding({
            check: 'exposed-files',
            title: probe.titleMissing,
            severity: probe.severity,
            impact: probe.impactMissing,
            remediation: probe.remediationMissing,
            references: probe.references,
            confidence: 'high',
          }),
        );
      }
    }

    if (ctx.budget.remaining > 2) await checkRobots(ctx, origin, findings);

    return findings;
  },
};

/** Never echo a full credential back into a report that may be shared. */
function redact(text) {
  return text
    .replace(/((?:password|passwd|secret|token|api_?key|access_?key)\s*[:=]\s*)(\S{4,})/gi, '$1<redacted>')
    .replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*/, '$1 <redacted>');
}
