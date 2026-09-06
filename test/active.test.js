/**
 * Active (intrusive) detection tests.
 *
 * Two ephemeral local servers stand in for real targets: one deliberately
 * vulnerable, one hardened. The vulnerable app must produce the expected
 * findings (true positives); the hardened app must produce none (no false
 * positives). That pairing is the whole point — a scanner that flags a
 * correctly-built site is worse than useless, because its real findings stop
 * being believed.
 *
 * Everything is loopback, so it runs offline and needs no network.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { scan } from '../server/scanner.js';

const enc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function page(body) {
  return (
    `<!doctype html><html><head><title>t</title></head><body>${body}` +
    '<form action="/search" method="GET"><input name="q"><input type="submit"></form>' +
    '</body></html>'
  );
}

/**
 * Wrap a handler so a thrown error becomes a 500, the way a real server
 * behaves. Without this, a probe that makes Node's own header validation throw
 * (a decoded CRLF in a Location value) would crash the in-process fixture as an
 * uncaught exception rather than returning an error response over the wire.
 */
function resilient(handler) {
  return (req, res) => {
    try {
      handler(req, res);
    } catch {
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('error');
    }
  };
}

/** A server with a reflected XSS, error-based SQLi, SSTI, traversal, and open redirect. */
function vulnerableServer() {
  return http.createServer(resilient((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (req.method === 'OPTIONS') return res.writeHead(204, { allow: 'GET, POST, PUT, DELETE, TRACE' }).end();
    if (req.method === 'TRACE') return res.writeHead(200, { 'content-type': 'message/http' }).end(`TRACE ${req.url}`);

    if (u.pathname === '/search') {
      const q = u.searchParams.get('q') || '';
      if (q.includes("'")) {
        return res.writeHead(500, { 'content-type': 'text/html' }).end(page(`You have an error in your SQL syntax near ${q}`));
      }
      const out = q.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_, a, b) => String(Number(a) * Number(b)));
      return res.writeHead(200, { 'content-type': 'text/html' }).end(page(`Results: ${out}`)); // raw reflection
    }
    if (u.pathname === '/file') {
      const name = u.searchParams.get('name') || '';
      if (name.includes('etc/passwd')) {
        return res.writeHead(200, { 'content-type': 'text/plain' }).end('root:x:0:0:root:/root:/bin/bash\n');
      }
      return res.writeHead(200, { 'content-type': 'text/plain' }).end(`file: ${name}`);
    }
    if (u.pathname === '/go') {
      return res.writeHead(302, { location: u.searchParams.get('next') || '/' }).end();
    }
    return res.writeHead(200, { 'content-type': 'text/html' }).end(page('home'));
  }));
}

/** A server that echoes input safely, parametrizes SQL, and confines paths. */
function safeServer() {
  return http.createServer(resilient((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (req.method === 'OPTIONS') return res.writeHead(204, { allow: 'GET, POST' }).end();
    if (req.method === 'TRACE') return res.writeHead(405).end();

    if (u.pathname === '/search') {
      return res.writeHead(200, { 'content-type': 'text/html' }).end(page(`Results: ${enc(u.searchParams.get('q') || '')}`));
    }
    if (u.pathname === '/file') {
      return res.writeHead(200, { 'content-type': 'text/plain' }).end(`not found: ${enc(u.searchParams.get('name') || '')}`);
    }
    if (u.pathname === '/go') {
      const next = u.searchParams.get('next') || '/';
      const ok = next.startsWith('/') && !next.startsWith('//');
      return res.writeHead(302, { location: ok ? next : '/' }).end();
    }
    return res.writeHead(200, { 'content-type': 'text/html' }).end(page('home'));
  }));
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

async function activeScan(url) {
  return scan({ url, authorized: true, active: true });
}

const activeTitles = (report) =>
  report.findings.filter((f) => f.check.startsWith('active')).map((f) => f.title);

test('active mode detects reflected XSS, SQLi, and SSTI on a vulnerable app', async () => {
  const server = vulnerableServer();
  const port = await listen(server);
  try {
    const report = await activeScan(`http://127.0.0.1:${port}/search?q=hi`);
    const titles = activeTitles(report);
    assert.ok(titles.some((t) => /cross-site scripting/i.test(t)), 'should find XSS');
    assert.ok(titles.some((t) => /SQL injection/i.test(t)), 'should find SQLi');
    assert.ok(titles.some((t) => /template injection/i.test(t)), 'should find SSTI');
    assert.equal(report.meta.mode, 'active');
  } finally {
    server.close();
  }
});

test('active mode detects path traversal', async () => {
  const server = vulnerableServer();
  const port = await listen(server);
  try {
    const report = await activeScan(`http://127.0.0.1:${port}/file?name=x`);
    assert.ok(activeTitles(report).some((t) => /traversal|file inclusion/i.test(t)));
  } finally {
    server.close();
  }
});

test('active mode detects an open redirect', async () => {
  const server = vulnerableServer();
  const port = await listen(server);
  try {
    const report = await activeScan(`http://127.0.0.1:${port}/go?next=/home`);
    assert.ok(activeTitles(report).some((t) => /open redirect/i.test(t)));
  } finally {
    server.close();
  }
});

test('active mode detects TRACE being enabled', async () => {
  const server = vulnerableServer();
  const port = await listen(server);
  try {
    const report = await activeScan(`http://127.0.0.1:${port}/go?next=/x`);
    assert.ok(activeTitles(report).some((t) => /TRACE/i.test(t)));
  } finally {
    server.close();
  }
});

test('a hardened app yields no active findings (no false positives)', async () => {
  const server = safeServer();
  const port = await listen(server);
  try {
    for (const path of ['/search?q=hi', '/file?name=x', '/go?next=/a']) {
      const report = await activeScan(`http://127.0.0.1:${port}${path}`);
      const titles = activeTitles(report);
      assert.deepEqual(titles, [], `${path} produced false positives: ${titles.join(', ')}`);
    }
  } finally {
    server.close();
  }
});

test('a passive scan never runs the active tier', async () => {
  const server = vulnerableServer();
  const port = await listen(server);
  try {
    const report = await scan({ url: `http://127.0.0.1:${port}/search?q=hi`, authorized: true });
    assert.equal(report.meta.mode, 'passive');
    assert.equal(activeTitles(report).length, 0, 'active checks must not run without active:true');
    // The XSS is real, but a passive scan must not claim to have found it.
    assert.ok(!report.findings.some((f) => /cross-site scripting/i.test(f.title)));
  } finally {
    server.close();
  }
});
