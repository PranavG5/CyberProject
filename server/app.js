/**
 * Request handling: static UI plus the scan API.
 *
 * Deliberately just a function of (req, res). Node's own http server and a
 * serverless platform both hand you exactly that pair, so the same router runs
 * as a long-lived local process and as a Vercel function with no adapter and no
 * second implementation to keep in step.
 *
 * Built on the standard library with no framework, which keeps the tool's own
 * dependency surface at zero. For a security utility that is worth the handful
 * of extra lines: every transitive package would be one more thing to trust.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import config from './config.js';
import { runScan, scan } from './scanner.js';
import { toMarkdown } from './lib/report.js';
import { CHECKS, ACTIVE_CHECKS } from './checks/index.js';
import { detectTargets } from './lib/detect.js';
import { parseTarget } from './lib/target.js';
import {
  COOKIE_NAME,
  challengeFor,
  checkOwnership,
  grantCookie,
  grantCovers,
  issueGrant,
  parseCookies,
  readGrant,
  verificationAvailable,
} from './lib/verification.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

/**
 * Simple fixed-window rate limit per client address.
 *
 * The scanner is a tool that makes outbound requests on request. Without a
 * limit, anyone who can reach this port can use the process as a traffic
 * amplifier pointed at a third party.
 */
const rateLimiter = (() => {
  const windows = new Map();
  const WINDOW_MS = 60_000;
  const MAX_SCANS_PER_WINDOW = 10;

  return function allow(key) {
    const now = Date.now();
    const entry = windows.get(key);
    if (!entry || now - entry.start > WINDOW_MS) {
      windows.set(key, { start: now, count: 1 });
      return { ok: true };
    }
    entry.count += 1;
    if (entry.count > MAX_SCANS_PER_WINDOW) {
      return { ok: false, retryAfterMs: WINDOW_MS - (now - entry.start) };
    }
    return { ok: true };
  };
})();

/**
 * Reject requests to the API that did not come from the scanner's own UI.
 *
 * This server binds to localhost, which a malicious page in the user's browser
 * can still reach. Two headers are checked because neither alone is enough:
 *
 *   - `Origin` catches cross-origin fetch and XHR, but browsers omit it on
 *     plain GET navigations and subresource loads.
 *   - `Sec-Fetch-Site` catches exactly those: an <img src> or <script src>
 *     pointing at the scan endpoint arrives with `cross-site` and no Origin.
 *     Without this check a hostile page could not read the result, but could
 *     still make the scanner fire requests at the user's internal network.
 *
 * Non-browser clients (curl, the CLI) send neither and are allowed through.
 */
function isSameOriginRequest(req) {
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'none') return false;

  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host === req.headers.host;
  } catch {
    return false;
  }
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

async function readJsonBody(req, limitBytes = 64 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limitBytes) {
      const error = new Error('Request body too large.');
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    const error = new Error('Request body must be valid JSON.');
    error.status = 400;
    throw error;
  }
}

async function serveStatic(req, res, urlPath) {
  const relative = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, relative);

  // Never serve outside the public directory, whatever the request says.
  if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== path.join(PUBLIC_DIR, 'index.html')) {
    res.writeHead(403).end('Forbidden');
    return;
  }

  try {
    const data = await fs.readFile(resolved);
    const type = MIME_TYPES[path.extname(resolved)] || 'application/octet-stream';
    res.writeHead(200, {
      'content-type': type,
      'content-length': data.length,
      'cache-control': 'no-cache',
      'x-content-type-options': 'nosniff',
      // The UI it serves should hold itself to the standard it measures.
      'content-security-policy':
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
        "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
      'referrer-policy': 'no-referrer',
      'x-frame-options': 'DENY',
    });
    res.end(data);
  } catch {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }).end('Not found');
  }
}

/** Stream a scan to the client as server-sent events. */
async function handleScanStream(req, res, query, grantedDomains) {
  const controller = new AbortController();
  req.on('close', () => controller.abort());

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });

  const send = (event) => {
    if (res.writableEnded) return;
    res.write(`data: ${JSON.stringify(event)}\n\n`);
  };

  // Keep intermediaries from closing an idle connection during a slow check.
  const heartbeat = setInterval(() => {
    if (!res.writableEnded) res.write(': keepalive\n\n');
  }, 15_000);

  try {
    for await (const event of runScan({
      url: query.get('url'),
      authorized: query.get('authorized') === 'true',
      checks: query.get('checks')?.split(',').filter(Boolean),
      active: query.get('active') === 'true',
      grantedDomains,
      signal: controller.signal,
    })) {
      send(event);
    }
  } catch (error) {
    send({
      type: 'scan:error',
      code: error.code || 'SCAN_FAILED',
      message: error.message,
    });
  } finally {
    clearInterval(heartbeat);
    if (!res.writableEnded) res.end();
  }
}



/**
 * Record that a scan was requested.
 *
 * With verification off, the authorization checkbox is taken at face value, so
 * this line is the only record of what a shared instance was asked to do. It
 * costs nothing — the hosting platform already captures stdout — and it is the
 * difference between being able to answer an abuse report and not.
 *
 * Records the request, not the outcome — a target the scanner then refuses is
 * still worth having in the log, arguably more so.
 *
 * Only on hosted instances: on a laptop it would be noise about yourself.
 */
function logScanRequest(req, target, active = false) {
  if (!config.hosted) return;

  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const client = forwarded || req.socket?.remoteAddress || 'unknown';

  process.stdout.write(
    `${JSON.stringify({
      event: 'scan_requested',
      at: new Date().toISOString(),
      mode: active ? 'active' : 'passive',
      target,
      client,
      agent: String(req.headers['user-agent'] || '').slice(0, 120),
    })}\n`,
  );
}

/**
 * Decide whether this request may scan this target.
 *
 * Returns null to proceed, or a payload describing what the caller must do
 * first. A public instance is where this matters: without it, anyone can point
 * the deployment at a third party and it is the operator who has to answer for
 * the traffic. On a laptop the whole thing is skipped, because the only person
 * you would be protecting the user from is themselves.
 *
 * @returns {{status: number, body: object} | null}
 */
function verificationGate(req, rawUrl) {
  if (!config.requireVerification) return null;

  if (!verificationAvailable()) {
    return {
      status: 503,
      body: {
        error:
          'This instance requires domain verification but has no SENTINEL_SECRET configured, ' +
          'so no verification could ever succeed. The operator needs to set one.',
        code: 'NO_SECRET',
        operatorHint:
          'Generate with: openssl rand -hex 32 — then set SENTINEL_SECRET in the deployment environment.',
      },
    };
  }

  let hostname;
  try {
    hostname = parseTarget(rawUrl, { allowPrivate: config.allowPrivateTargets }).hostname;
  } catch {
    return null; // Let the scanner produce the real parse error.
  }

  const granted = readGrant(parseCookies(req.headers.cookie)[COOKIE_NAME]);
  if (grantCovers(granted, hostname)) return null;

  return {
    status: 403,
    body: {
      error: `Prove you control ${hostname} before scanning it.`,
      code: 'VERIFICATION_REQUIRED',
      challenge: challengeFor(hostname),
    },
  };
}

/**
 * Handle one request. Exported so both entry points share this exact code.
 *
 * @param {import("node:http").IncomingMessage} req
 * @param {import("node:http").ServerResponse} res
 */
export async function handleRequest(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const { pathname } = url;

  try {
    if (pathname.startsWith('/api/')) {
      if (!isSameOriginRequest(req)) {
        return sendJson(res, 403, {
          error: 'Cross-origin requests to the scanner API are not allowed.',
        });
      }

      if (pathname === '/api/health' && req.method === 'GET') {
        return sendJson(res, 200, {
          status: 'ok',
          version: '1.0.0',
          localMode: config.localMode,
          allowPrivateTargets: config.allowPrivateTargets,
          requireVerification: config.requireVerification,
          verificationAvailable: verificationAvailable(),
          hosted: config.hosted,
          activeAllowed: config.active.allowed,
          activeNeedsVerification: config.hosted && !config.active.unverifiedHosted,
        });
      }

      if (pathname === '/api/detect' && req.method === 'GET') {
        // Only meaningful when local targets are scannable at all.
        if (!config.allowPrivateTargets) return sendJson(res, 200, { targets: [] });
        return sendJson(res, 200, { targets: await detectTargets() });
      }

      if (pathname === '/api/checks' && req.method === 'GET') {
        return sendJson(res, 200, {
          checks: CHECKS.map(({ id, title, description }) => ({ id, title, description, tier: 'passive' })),
          activeChecks: ACTIVE_CHECKS.map(({ id, title, description }) => ({
            id,
            title,
            description,
            tier: 'active',
          })),
        });
      }

      // Show the challenge for a target without attempting to check it yet.
      if (pathname === '/api/verify/challenge' && req.method === 'GET') {
        if (!verificationAvailable()) {
          return sendJson(res, 503, {
            error:
              'This instance requires domain verification but has no SENTINEL_SECRET configured, ' +
              'so no verification could ever succeed.',
            code: 'NO_SECRET',
            operatorHint:
              'Generate with: openssl rand -hex 32 — then set SENTINEL_SECRET in the deployment environment.',
          });
        }
        const target = url.searchParams.get('url');
        if (!target) return sendJson(res, 400, { error: 'Pass a url to build a challenge for.' });
        try {
          const { hostname } = parseTarget(target, { allowPrivate: config.allowPrivateTargets });
          return sendJson(res, 200, { challenge: challengeFor(hostname) });
        } catch (error) {
          return sendJson(res, 400, { error: error.message });
        }
      }

      // Check the proof and, on success, hand back a signed grant.
      if (pathname === '/api/verify' && req.method === 'POST') {
        if (!verificationAvailable()) {
          return sendJson(res, 503, {
            error: 'This instance has no SENTINEL_SECRET configured, so verification cannot succeed.',
            code: 'NO_SECRET',
            operatorHint:
              'Generate with: openssl rand -hex 32 — then set SENTINEL_SECRET in the deployment environment.',
          });
        }
        const body = await readJsonBody(req);
        if (!body.url) return sendJson(res, 400, { error: 'Pass the url you are verifying.' });

        let hostname;
        try {
          ({ hostname } = parseTarget(body.url, { allowPrivate: config.allowPrivateTargets }));
        } catch (error) {
          return sendJson(res, 400, { error: error.message });
        }

        const result = await checkOwnership(hostname);
        if (!result.verified) {
          return sendJson(res, 400, {
            verified: false,
            error:
              `Could not find the verification token for ${result.domain}. DNS changes can take a ` +
              'few minutes to propagate — wait a moment and try again.',
            challenge: challengeFor(hostname),
          });
        }

        const existing = readGrant(parseCookies(req.headers.cookie)[COOKIE_NAME]);
        res.setHeader('set-cookie', grantCookie(issueGrant([result.domain], existing)));
        return sendJson(res, 200, {
          verified: true,
          domain: result.domain,
          method: result.method,
        });
      }

      // Which domains this browser has already proven.
      if (pathname === '/api/verify/status' && req.method === 'GET') {
        return sendJson(res, 200, {
          required: config.requireVerification,
          available: verificationAvailable(),
          domains: readGrant(parseCookies(req.headers.cookie)[COOKIE_NAME]),
        });
      }

      const clientKey = req.socket.remoteAddress || 'unknown';

      if (pathname === '/api/scan/stream' && req.method === 'GET') {
        const verdict = rateLimiter(clientKey);
        if (!verdict.ok) {
          return sendJson(res, 429, {
            error: `Too many scans. Try again in ${Math.ceil(verdict.retryAfterMs / 1000)}s.`,
          });
        }
        const streamGate = verificationGate(req, url.searchParams.get('url'));
        if (streamGate) return sendJson(res, streamGate.status, streamGate.body);
        logScanRequest(req, url.searchParams.get('url'), url.searchParams.get('active') === 'true');
        const streamGrant = readGrant(parseCookies(req.headers.cookie)[COOKIE_NAME]);
        return handleScanStream(req, res, url.searchParams, streamGrant);
      }

      if (pathname === '/api/scan' && req.method === 'POST') {
        const verdict = rateLimiter(clientKey);
        if (!verdict.ok) {
          return sendJson(res, 429, {
            error: `Too many scans. Try again in ${Math.ceil(verdict.retryAfterMs / 1000)}s.`,
          });
        }
        const body = await readJsonBody(req);
        const scanGate = verificationGate(req, body.url);
        if (scanGate) return sendJson(res, scanGate.status, scanGate.body);
        logScanRequest(req, body.url, body.active === true);
        const report = await scan({
          url: body.url,
          authorized: body.authorized === true,
          active: body.active === true,
          grantedDomains: readGrant(parseCookies(req.headers.cookie)[COOKIE_NAME]),
          checks: body.checks,
        });
        if (body.format === 'markdown') {
          const markdown = toMarkdown(report);
          res.writeHead(200, {
            'content-type': 'text/markdown; charset=utf-8',
            'content-length': Buffer.byteLength(markdown),
          });
          return res.end(markdown);
        }
        return sendJson(res, 200, report);
      }

      if (pathname === '/api/report/markdown' && req.method === 'POST') {
        const body = await readJsonBody(req, 4 * 1024 * 1024);
        if (!body?.report?.findings) {
          return sendJson(res, 400, { error: 'Expected a { report } payload from a completed scan.' });
        }
        const markdown = toMarkdown(body.report);
        res.writeHead(200, {
          'content-type': 'text/markdown; charset=utf-8',
          'content-length': Buffer.byteLength(markdown),
        });
        return res.end(markdown);
      }

      return sendJson(res, 404, { error: 'Unknown endpoint.' });
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return res.writeHead(405, { allow: 'GET, HEAD' }).end('Method not allowed');
    }

    return await serveStatic(req, res, pathname);
  } catch (error) {
    // A refused or malformed target is the caller's problem, not a server
    // fault. Returning 500 for these makes real failures impossible to spot in
    // logs and misleads anyone monitoring the deployment.
    const CLIENT_ERRORS = new Set(['InvalidTargetError', 'BlockedTargetError']);
    const status = error.status || (CLIENT_ERRORS.has(error.name) ? 400 : 500);
    if (!res.headersSent) {
      return sendJson(res, status, {
        error: error.message || 'Internal error.',
        code: error.code || undefined,
      });
    }
    if (!res.writableEnded) res.end();
  }
}

export default handleRequest;
