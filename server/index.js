/**
 * HTTP server: static UI plus the scan API.
 *
 * Built on node:http with no framework, which keeps the tool's own dependency
 * surface at zero. For a security utility that is worth the handful of extra
 * lines: every transitive package here would be one more thing to trust.
 */

import http from 'node:http';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import config from './config.js';
import { runScan, scan } from './scanner.js';
import { toMarkdown } from './lib/report.js';
import { CHECKS } from './checks/index.js';
import { detectTargets } from './lib/detect.js';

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
async function handleScanStream(req, res, query) {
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

const server = http.createServer(async (req, res) => {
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
        });
      }

      if (pathname === '/api/detect' && req.method === 'GET') {
        // Only meaningful when local targets are scannable at all.
        if (!config.allowPrivateTargets) return sendJson(res, 200, { targets: [] });
        return sendJson(res, 200, { targets: await detectTargets() });
      }

      if (pathname === '/api/checks' && req.method === 'GET') {
        return sendJson(res, 200, {
          checks: CHECKS.map(({ id, title, description }) => ({ id, title, description })),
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
        return handleScanStream(req, res, url.searchParams);
      }

      if (pathname === '/api/scan' && req.method === 'POST') {
        const verdict = rateLimiter(clientKey);
        if (!verdict.ok) {
          return sendJson(res, 429, {
            error: `Too many scans. Try again in ${Math.ceil(verdict.retryAfterMs / 1000)}s.`,
          });
        }
        const body = await readJsonBody(req);
        const report = await scan({
          url: body.url,
          authorized: body.authorized === true,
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
    const status = error.status || (error.name === 'InvalidTargetError' ? 400 : 500);
    if (!res.headersSent) {
      return sendJson(res, status, {
        error: error.message || 'Internal error.',
        code: error.code || undefined,
      });
    }
    if (!res.writableEnded) res.end();
  }
});

server.listen(config.port, config.host, () => {
  const shown = config.host === '0.0.0.0' ? 'localhost' : config.host;
  const url = `http://${shown}:${config.port}`;

  const mode = config.localMode
    ? '  Local mode: your own dev servers (localhost, 127.0.0.1, LAN) can be scanned.\n'
    : config.allowPrivateTargets
      ? '  WARNING: bound to a non-loopback address with private targets ENABLED.\n' +
        '           Anyone who can reach this port can scan your internal network.\n'
      : '  Shared mode: private and loopback targets are refused.\n';

  process.stdout.write(
    `\n  Sentinel Scanner  ${url}\n\n` +
      mode +
      '  Scan only systems you own or are explicitly authorized to test.\n\n',
  );

  if (process.env.SENTINEL_OPEN === '1') openBrowser(url);
});

/** Open the default browser, best-effort and never fatal. */
function openBrowser(url) {
  const command =
    process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'start' : 'xdg-open';
  try {
    spawn(command, [url], { stdio: 'ignore', detached: true, shell: process.platform === 'win32' })
      .on('error', () => {})
      .unref();
  } catch {
    /* A headless box has no browser to open; the URL is printed above. */
  }
}

export default server;
