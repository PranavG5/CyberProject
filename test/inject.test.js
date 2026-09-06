/**
 * Injection-point discovery tests.
 *
 * Discovery decides what active checks can even reach, and one subtlety has
 * already caused a real miss: query parameters must come from the URL that was
 * requested, not the URL after redirects, or an open-redirect endpoint drops
 * the very parameter that makes it worth probing.
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { discoverInjectionPoints, marker } from '../server/lib/inject.js';

test('query parameters are discovered from the requested URL', () => {
  const points = discoverInjectionPoints(new URL('https://x.test/go?next=/home&ref=a'), '');
  const params = points.map((p) => p.param).sort();
  assert.deepEqual(params, ['next', 'ref']);
  assert.equal(points[0].method, 'GET');
});

test('query params survive even when the final URL redirected them away', () => {
  // requestedUrl keeps ?next=…; the form base is the redirected page.
  const points = discoverInjectionPoints(
    new URL('https://x.test/go?next=/home'),
    '',
    new URL('https://x.test/home'),
  );
  assert.ok(points.some((p) => p.param === 'next'));
});

test('form fields are discovered and resolved against the form base', () => {
  const html =
    '<form action="/login" method="post">' +
    '<input name="user"><input name="pass" type="password">' +
    '<input type="submit" name="go"></form>';
  const points = discoverInjectionPoints(new URL('https://x.test/page'), html);
  const login = points.filter((p) => p.action === 'https://x.test/login');
  assert.deepEqual(login.map((p) => p.param).sort(), ['pass', 'user']); // submit excluded
  assert.equal(login[0].method, 'POST');
});

test('a submit button and file input are not treated as fuzzable fields', () => {
  const html = '<form action="/a"><input name="ok" type="submit"><input name="up" type="file"></form>';
  const points = discoverInjectionPoints(new URL('https://x.test/'), html);
  assert.equal(points.length, 0);
});

test('duplicate points are de-duplicated', () => {
  const html = '<form action="/search" method="get"><input name="q"></form>';
  // q appears both as a query param and as a form field on the same endpoint.
  const points = discoverInjectionPoints(new URL('https://x.test/search?q=1'), html);
  const forSearchQ = points.filter((p) => p.param === 'q' && p.method === 'GET');
  assert.equal(forSearchQ.length, 1);
});

test('markers are unique and unpredictable', () => {
  assert.notEqual(marker(), marker());
  assert.match(marker(), /^szx[0-9a-f]{10}$/);
});

test('probeRawQuery sends a percent-encoded value verbatim, not double-encoded', async () => {
  // The CRLF check depends on the server receiving %0d%0a, not %250d%250a.
  // (A CRLF-vulnerable server itself cannot be built in Node — it throws
  // ERR_INVALID_CHAR on a header with a newline — so the check's byte fidelity
  // is what we can and must verify here.)
  const http = await import('node:http');
  const { RequestQueue, RequestBudget } = await import('../server/lib/rate-limiter.js');
  const { probeRawQuery } = await import('../server/lib/inject.js');

  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(req.url);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    const ctx = {
      queue: new RequestQueue({ concurrency: 1, delayMs: 0 }),
      budget: new RequestBudget(5),
      allowPrivateTargets: true,
      timeoutMs: 5000,
      maxBodyBytes: 9999,
    };
    const point = { method: 'GET', action: `http://127.0.0.1:${port}/x`, param: 'lang', params: { lang: 'en' } };
    const resp = await probeRawQuery(point, 'a%0d%0aX-Test:1', ctx);
    assert.ok(resp.body.includes('lang=a%0d%0aX-Test:1'), 'raw value must survive verbatim');
    assert.ok(!resp.body.includes('%250d'), 'must not be double-encoded');
  } finally {
    server.close();
  }
});
