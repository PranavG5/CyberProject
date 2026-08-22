/**
 * Target detection.
 *
 * The fastest scan is the one you did not have to type a URL for. This module
 * guesses what the developer probably wants to check: a dev server already
 * listening on this machine, or the site named in the project's own metadata.
 *
 * Everything here is best-effort and local. Port probing opens a TCP
 * connection and closes it immediately without sending a byte, which is the
 * same thing any "is the port up" check does.
 */

import net from 'node:net';
import fs from 'node:fs/promises';
import path from 'node:path';

/** Ports that dev servers habitually use, roughly in order of likelihood. */
const DEV_PORTS = [
  { port: 3000, hint: 'Next.js, Create React App, Express' },
  { port: 5173, hint: 'Vite' },
  { port: 8080, hint: 'Vue CLI, Tomcat, generic' },
  { port: 8000, hint: 'Django, Python http.server' },
  { port: 4200, hint: 'Angular' },
  { port: 3001, hint: 'secondary dev server' },
  { port: 5000, hint: 'Flask, .NET' },
  { port: 4321, hint: 'Astro' },
  { port: 1313, hint: 'Hugo' },
  { port: 9000, hint: 'PHP, SonarQube, generic' },
  { port: 8888, hint: 'Jupyter, generic' },
  { port: 7357, hint: 'test server' },
];

/** True if something accepts a TCP connection on this port. */
function isPortOpen(port, timeoutMs = 300) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    const done = (result) => {
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
    socket.connect(port, '127.0.0.1');
  });
}

/** Find dev servers currently listening on this machine. */
export async function detectLocalServers() {
  const results = await Promise.all(
    DEV_PORTS.map(async ({ port, hint }) =>
      (await isPortOpen(port)) ? { url: `http://localhost:${port}`, source: 'local', hint } : null,
    ),
  );
  return results.filter(Boolean);
}

/** Read a deployed URL out of the project's own metadata, if it names one. */
export async function detectProjectUrl(cwd = process.cwd()) {
  const found = [];

  try {
    const raw = await fs.readFile(path.join(cwd, 'package.json'), 'utf8');
    const pkg = JSON.parse(raw);

    for (const [field, value] of [
      ['homepage', pkg.homepage],
      ['repository.url', typeof pkg.repository === 'object' ? pkg.repository?.url : undefined],
    ]) {
      if (typeof value !== 'string') continue;
      // A repository URL is where the code lives, not where the site is served.
      if (field.startsWith('repository')) continue;
      try {
        const url = new URL(value);
        if (url.protocol === 'https:' || url.protocol === 'http:') {
          found.push({ url: url.origin, source: 'package.json', hint: `"${field}" field` });
        }
      } catch {
        /* not a URL */
      }
    }
  } catch {
    /* no package.json, or it is not readable */
  }

  return found;
}

/**
 * Everything worth suggesting, most likely first.
 * @returns {Promise<Array<{url: string, source: string, hint: string}>>}
 */
export async function detectTargets(cwd = process.cwd()) {
  const [local, project] = await Promise.all([detectLocalServers(), detectProjectUrl(cwd)]);

  const seen = new Set();
  return [...local, ...project].filter((entry) => {
    if (seen.has(entry.url)) return false;
    seen.add(entry.url);
    return true;
  });
}
