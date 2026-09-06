/**
 * Brute-forcing / intrusive active checks: content discovery (forced browsing)
 * and login brute-force-protection testing.
 *
 * As with active.test.js, each behaviour is pinned with a paired fixture: a
 * deliberately-weak server that must produce the finding (true positive) and a
 * hardened one that must not (no false positive). Everything runs on loopback,
 * so the suite stays offline.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { scan } from '../server/scanner.js';

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

const titlesFor = (report, check) =>
  report.findings.filter((f) => f.check === check).map((f) => f.title);

/* ------------------------------------------------------- content discovery */

/** Serves an exposed phpMyAdmin console and a downloadable backup archive. */
function exposedContentServer() {
  return http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/phpmyadmin/') {
      return res
        .writeHead(200, { 'content-type': 'text/html' })
        .end('<html><body>phpMyAdmin — pma_username set_session</body></html>');
    }
    if (u.pathname === '/backup.zip') {
      return res
        .writeHead(200, { 'content-type': 'application/zip' })
        .end(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]));
    }
    if (u.pathname === '/') {
      return res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>home</body></html>');
    }
    // A real 404 for everything else, so discovery hits are unambiguous.
    return res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>not found</body></html>');
  });
}

/** Serves a home page and a genuine 404 for every probed path. */
function hardenedContentServer() {
  return http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/') {
      return res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>home</body></html>');
    }
    return res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>not found</body></html>');
  });
}

async function discover(url) {
  return scan({ url, authorized: true, active: true, checks: ['active-content-discovery'] });
}

test('content discovery brute-forces and reports an exposed admin console and backup', async () => {
  const server = exposedContentServer();
  const port = await listen(server);
  try {
    const report = await discover(`http://127.0.0.1:${port}/`);
    const titles = titlesFor(report, 'active-content-discovery');
    assert.ok(titles.some((t) => /phpMyAdmin/i.test(t)), `expected phpMyAdmin finding, got: ${titles}`);
    assert.ok(titles.some((t) => /archive|backup/i.test(t)), `expected backup finding, got: ${titles}`);
  } finally {
    server.close();
  }
});

test('content discovery reports nothing against a server that 404s unknown paths', async () => {
  const server = hardenedContentServer();
  const port = await listen(server);
  try {
    const report = await discover(`http://127.0.0.1:${port}/`);
    assert.deepEqual(titlesFor(report, 'active-content-discovery'), []);
  } finally {
    server.close();
  }
});

test('content-discovery findings explain how attackers exploit the weakness', async () => {
  const server = exposedContentServer();
  const port = await listen(server);
  try {
    const report = await discover(`http://127.0.0.1:${port}/`);
    const finding = report.findings.find((f) => f.check === 'active-content-discovery');
    assert.ok(finding, 'expected at least one content-discovery finding');
    assert.ok(
      typeof finding.exploitation === 'string' && /forced browsing|gobuster|wordlist/i.test(finding.exploitation),
      'the finding should carry an attacker-exploitation narrative',
    );
  } finally {
    server.close();
  }
});

/* ---------------------------------------------------- brute-force protection */

const LOGIN_PAGE =
  '<!doctype html><html><body><form action="/login" method="POST">' +
  '<input name="username" type="text"><input name="password" type="password">' +
  '<input type="hidden" name="csrf" value="t"><input type="submit"></form></body></html>';

/** A login endpoint that never throttles: every attempt gets the same answer. */
function unthrottledLoginServer() {
  return http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (req.method === 'POST' && u.pathname === '/login') {
      return res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>Invalid credentials</body></html>');
    }
    return res.writeHead(200, { 'content-type': 'text/html' }).end(LOGIN_PAGE);
  });
}

/** A login endpoint that rate-limits after a couple of failed attempts. */
function throttledLoginServer() {
  let attempts = 0;
  return http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (req.method === 'POST' && u.pathname === '/login') {
      attempts += 1;
      if (attempts > 2) {
        return res
          .writeHead(429, { 'content-type': 'text/html', 'retry-after': '60' })
          .end('<html><body>Too many attempts. Try again later.</body></html>');
      }
      return res.writeHead(401, { 'content-type': 'text/html' }).end('<html><body>Invalid credentials</body></html>');
    }
    return res.writeHead(200, { 'content-type': 'text/html' }).end(LOGIN_PAGE);
  });
}

async function bruteforce(url) {
  return scan({ url, authorized: true, active: true, checks: ['active-auth-bruteforce'] });
}

test('brute-force check flags a login form with no rate limiting or lockout', async () => {
  const server = unthrottledLoginServer();
  const port = await listen(server);
  try {
    const report = await bruteforce(`http://127.0.0.1:${port}/`);
    const titles = titlesFor(report, 'active-auth-bruteforce');
    assert.ok(titles.some((t) => /brute-force protection/i.test(t)), `expected a finding, got: ${titles}`);
  } finally {
    server.close();
  }
});

test('brute-force check stays silent when the endpoint throttles (no false positive)', async () => {
  const server = throttledLoginServer();
  const port = await listen(server);
  try {
    const report = await bruteforce(`http://127.0.0.1:${port}/`);
    assert.deepEqual(titlesFor(report, 'active-auth-bruteforce'), []);
  } finally {
    server.close();
  }
});

test('brute-force check uses invalid, non-existent usernames', async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (req.method === 'POST' && u.pathname === '/login') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        seen.push(body);
        res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>Invalid</body></html>');
      });
      return;
    }
    return res.writeHead(200, { 'content-type': 'text/html' }).end(LOGIN_PAGE);
  });
  const port = await listen(server);
  try {
    await bruteforce(`http://127.0.0.1:${port}/`);
    assert.ok(seen.length > 0, 'the check should have sent login attempts');
    for (const body of seen) {
      assert.ok(/sentinel-probe-/.test(body), `usernames must be bogus probes, got: ${body}`);
    }
  } finally {
    server.close();
  }
});

/* ------------------------------------------------------------ tier isolation */

test('neither brute-force check runs in passive mode', async () => {
  const server = exposedContentServer();
  const port = await listen(server);
  try {
    const report = await scan({ url: `http://127.0.0.1:${port}/`, authorized: true });
    assert.equal(report.meta.mode, 'passive');
    assert.equal(titlesFor(report, 'active-content-discovery').length, 0);
    assert.equal(titlesFor(report, 'active-auth-bruteforce').length, 0);
  } finally {
    server.close();
  }
});
