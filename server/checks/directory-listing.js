/**
 * Open directory listing check.
 *
 * When a directory has no index file, many servers helpfully render the file
 * list instead. That turns "you need to know the filename" into "here is every
 * filename", which is how forgotten backups, exports, and credential files get
 * discovered in the first place.
 */

import { createFinding, REF } from '../lib/findings.js';
import { tryFetch } from '../lib/http-client.js';
import { isHtml } from '../lib/parse.js';

/** Directories common enough to be worth one request each. */
const CANDIDATE_PATHS = [
  '/',
  '/uploads/',
  '/files/',
  '/backup/',
  '/backups/',
  '/assets/',
  '/static/',
  '/images/',
  '/img/',
  '/docs/',
  '/tmp/',
  '/old/',
];

/** Signatures emitted by the autoindex modules of the major servers. */
const LISTING_SIGNATURES = [
  { pattern: /<title>\s*Index of \//i, server: 'Apache or nginx autoindex' },
  { pattern: /<h1>\s*Index of \//i, server: 'Apache or nginx autoindex' },
  { pattern: /\[To Parent Directory\]/i, server: 'IIS directory browsing' },
  { pattern: /<title>\s*Directory Listing For/i, server: 'Tomcat directory listing' },
  { pattern: /Parent Directory<\/a>/i, server: 'generic autoindex' },
];

function detectListing(response) {
  if (!response || response.status !== 200 || !isHtml(response)) return null;
  const body = response.body || '';
  for (const signature of LISTING_SIGNATURES) {
    if (signature.pattern.test(body)) {
      const match = body.match(signature.pattern);
      return { server: signature.server, excerpt: match ? match[0] : '' };
    }
  }
  return null;
}

/** Pull a few filenames out of the listing so the report shows what leaked. */
function sampleEntries(body) {
  const entries = [];
  for (const match of body.matchAll(/<a\s+[^>]*href\s*=\s*["']([^"'?][^"']*)["'][^>]*>/gi)) {
    const href = match[1];
    if (href.startsWith('/') || href.startsWith('..') || href.startsWith('http')) continue;
    entries.push(href);
    if (entries.length >= 12) break;
  }
  return entries;
}

export default {
  id: 'directory-listing',
  title: 'Directory listings',
  description: 'Checks whether the server renders a browsable file index for common directories.',

  async run(ctx) {
    const findings = [];
    const origin = new URL(ctx.baseline?.finalUrl || ctx.target.url.toString()).origin;
    const exposed = [];

    for (const path of CANDIDATE_PATHS) {
      if (ctx.budget.remaining <= 4) break;

      // The site root was already fetched for the baseline; reuse it.
      const response =
        path === '/' && ctx.baseline ? ctx.baseline : await tryFetch(`${origin}${path}`, ctx, {});

      const listing = detectListing(response);
      if (listing) {
        exposed.push({
          url: `${origin}${path}`,
          server: listing.server,
          entries: sampleEntries(response.body || ''),
        });
      }
    }

    if (!exposed.length) return findings;

    const sensitive = exposed.filter((entry) =>
      entry.entries.some((name) =>
        /\.(sql|bak|backup|old|zip|tar|gz|env|log|conf|config|key|pem|csv|xlsx?)$|^\.|~$/i.test(name),
      ),
    );

    findings.push(
      createFinding({
        check: 'directory-listing',
        title: `Directory listing enabled on ${exposed.length} path(s)`,
        severity: sensitive.length ? 'high' : 'medium',
        impact:
          'The server returns a browsable index of these directories, so anyone can enumerate every file in ' +
          'them without guessing names. Files that were "hidden" only by being unlinked are fully visible — ' +
          'database exports, editor backups, log files, and archived copies of the site are all commonly ' +
          'found this way.' +
          (sensitive.length
            ? ' At least one listing already contains files with extensions associated with backups, ' +
              'credentials, or data exports.'
            : ''),
        remediation:
          'Turn directory indexing off:\n\n' +
          '  nginx:   autoindex off;   (this is the default)\n' +
          '  Apache:  Options -Indexes\n' +
          '  IIS:     disable Directory Browsing in the feature settings\n\n' +
          'Placing an empty index.html in each directory hides the listing but leaves the files reachable by ' +
          'name, so remove anything that should not be public rather than relying on that alone.',
        evidence: exposed
          .map(
            (entry) =>
              `${entry.url}  (${entry.server})` +
              (entry.entries.length ? `\n    ${entry.entries.slice(0, 8).join('\n    ')}` : ''),
          )
          .join('\n\n'),
        references: [REF.owaspMisconfig, REF.owaspTop10],
        confidence: 'high',
        target: exposed[0].url,
      }),
    );

    return findings;
  },
};
