/**
 * Check behaviour tests.
 *
 * These use synthetic responses rather than live hosts so the suite is
 * deterministic and offline. The most important assertions are the negative
 * ones: a correctly configured response must produce zero findings, because a
 * scanner that cries wolf on healthy sites gets ignored on unhealthy ones.
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import securityHeaders from '../server/checks/security-headers.js';
import cookies from '../server/checks/cookies.js';
import contentSecurity from '../server/checks/content-security.js';
import informationDisclosure from '../server/checks/information-disclosure.js';
import { _internals as tlsInternals } from '../server/checks/tls.js';

const response = (overrides = {}) => ({
  url: 'https://x.test/',
  finalUrl: 'https://x.test/',
  status: 200,
  headers: { 'content-type': 'text/html' },
  setCookie: [],
  body: '',
  ...overrides,
});

const titles = (findings) => findings.map((finding) => finding.title);
const ids = (findings) => findings.map((finding) => finding.severity);

/* --------------------------------------------------------- security headers */

test('a bare response reports the expected missing headers', async () => {
  const findings = await securityHeaders.run({ baseline: response() });
  const found = titles(findings);
  assert.ok(found.some((t) => t.includes('Content-Security-Policy')));
  assert.ok(found.some((t) => t.includes('Strict-Transport-Security')));
  assert.ok(found.some((t) => t.includes('clickjacking')));
  assert.ok(found.some((t) => t.includes('X-Content-Type-Options')));
});

test('a hardened response produces no header findings', async () => {
  const findings = await securityHeaders.run({
    baseline: response({
      headers: {
        'content-type': 'text/html',
        'content-security-policy':
          "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=(), microphone=()',
        'cross-origin-opener-policy': 'same-origin',
      },
    }),
  });
  assert.deepEqual(findings, [], `unexpected findings: ${titles(findings).join(', ')}`);
});

test('HSTS is not required over plain HTTP', async () => {
  const findings = await securityHeaders.run({
    baseline: response({ url: 'http://x.test/', finalUrl: 'http://x.test/' }),
  });
  assert.ok(!titles(findings).some((t) => t.includes('Strict-Transport-Security')));
});

test('unsafe-inline in script-src is reported', async () => {
  const findings = await securityHeaders.run({
    baseline: response({
      headers: { 'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'" },
    }),
  });
  assert.ok(titles(findings).some((t) => t.includes("'unsafe-inline'")));
});

test('a nonce plus strict-dynamic downgrades the unsafe-inline finding', async () => {
  const findings = await securityHeaders.run({
    baseline: response({
      headers: {
        'content-security-policy':
          "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic' 'unsafe-inline'",
      },
    }),
  });
  const finding = findings.find((f) => f.title.includes("'unsafe-inline'"));
  assert.ok(finding);
  assert.equal(finding.severity, 'low');
});

test('X-Xss-Protection: 0 is correct and not reported', async () => {
  const findings = await securityHeaders.run({
    baseline: response({ headers: { 'x-xss-protection': '0' } }),
  });
  assert.ok(!titles(findings).some((t) => t.includes('X-Xss-Protection')));
});

test('X-Xss-Protection: 1; mode=block is reported as deprecated', async () => {
  const findings = await securityHeaders.run({
    baseline: response({ headers: { 'x-xss-protection': '1; mode=block' } }),
  });
  assert.ok(titles(findings).some((t) => t.includes('X-Xss-Protection')));
});

/* ------------------------------------------------------------------ cookies */

test('a well-configured session cookie produces no findings', async () => {
  const findings = await cookies.run({
    baseline: response({ setCookie: ['sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/'] }),
  });
  assert.deepEqual(findings, [], titles(findings).join(', '));
});

test('a session cookie without Secure is high severity', async () => {
  const findings = await cookies.run({
    baseline: response({ setCookie: ['sessionid=abc; HttpOnly; SameSite=Lax; Path=/'] }),
  });
  const finding = findings.find((f) => f.title.includes('Secure'));
  assert.ok(finding);
  assert.equal(finding.severity, 'high');
});

test('a non-session cookie without Secure is downgraded', async () => {
  const findings = await cookies.run({
    baseline: response({ setCookie: ['theme=dark; HttpOnly; SameSite=Lax; Path=/'] }),
  });
  const finding = findings.find((f) => f.title.includes('Secure'));
  assert.ok(finding);
  assert.equal(finding.severity, 'medium');
});

test('__Host- prefix violations are detected', async () => {
  const findings = await cookies.run({
    baseline: response({ setCookie: ['__Host-t=1; Secure; Path=/app; Domain=x.test'] }),
  });
  assert.ok(titles(findings).some((t) => t.includes('prefix')));
});

test('cookie values are never echoed into the report', async () => {
  const findings = await cookies.run({
    baseline: response({ setCookie: ['sessionid=SUPERSECRETVALUE; Path=/'] }),
  });
  for (const finding of findings) {
    assert.ok(
      !JSON.stringify(finding).includes('SUPERSECRETVALUE'),
      `cookie value leaked in "${finding.title}"`,
    );
  }
});

test('no Set-Cookie header means no cookie findings', async () => {
  assert.deepEqual(await cookies.run({ baseline: response() }), []);
});

/* --------------------------------------------------------- content security */

test('active mixed content is high severity, passive is low', async () => {
  const findings = await contentSecurity.run({
    baseline: response({
      body:
        '<html><head><script src="http://cdn.test/a.js"></script>' +
        '<img src="http://img.test/b.png"></head><body></body></html>',
    }),
  });
  const active = findings.find((f) => f.title.includes('Active mixed content'));
  const passive = findings.find((f) => f.title.includes('Passive mixed content'));
  assert.equal(active?.severity, 'high');
  assert.equal(passive?.severity, 'low');
});

test('a password field over HTTP is critical', async () => {
  const findings = await contentSecurity.run({
    baseline: response({
      url: 'http://x.test/',
      finalUrl: 'http://x.test/',
      body: '<form action="/login"><input type="password"></form>',
    }),
  });
  assert.ok(findings.some((f) => f.severity === 'critical'));
});

test('a password field over HTTPS is fine', async () => {
  const findings = await contentSecurity.run({
    baseline: response({ body: '<form action="/login"><input type="password"></form>' }),
  });
  assert.ok(!findings.some((f) => f.severity === 'critical'));
});

test('third-party scripts with integrity are not flagged', async () => {
  const findings = await contentSecurity.run({
    baseline: response({
      body: '<script src="https://cdn.test/a.js" integrity="sha384-x" crossorigin="anonymous"></script>',
    }),
  });
  assert.ok(!titles(findings).some((t) => t.includes('Subresource Integrity')));
});

test('same-origin scripts do not need integrity', async () => {
  const findings = await contentSecurity.run({
    baseline: response({ body: '<script src="https://x.test/app.js"></script>' }),
  });
  assert.ok(!titles(findings).some((t) => t.includes('Subresource Integrity')));
});

test('non-HTML responses are skipped', async () => {
  const findings = await contentSecurity.run({
    baseline: response({ headers: { 'content-type': 'application/json' }, body: '{"a":1}' }),
  });
  assert.deepEqual(findings, []);
});

/* --------------------------------------------------- information disclosure */

test('versioned banners are reported at low, unversioned at info', async () => {
  const versioned = await informationDisclosure.run({
    baseline: response({ headers: { server: 'Apache/2.4.29 (Ubuntu)' } }),
  });
  assert.equal(versioned.find((f) => f.title.includes('versions'))?.severity, 'low');

  const plain = await informationDisclosure.run({
    baseline: response({ headers: { server: 'cloudflare' } }),
  });
  assert.equal(plain.find((f) => f.title.includes('server technology'))?.severity, 'info');
});

test('stack traces are reported as high severity', async () => {
  const findings = await informationDisclosure.run({
    baseline: response({ body: 'Traceback (most recent call last):\n  File "/app/x.py", line 3' }),
  });
  assert.ok(findings.some((f) => f.severity === 'high'));
});

test('a clean response discloses nothing', async () => {
  const findings = await informationDisclosure.run({
    baseline: response({ body: '<html><body><h1>Hello</h1></body></html>' }),
  });
  assert.deepEqual(findings, [], titles(findings).join(', '));
});

/* ---------------------------------------------------------------------- TLS */

const cert = (overrides) => ({
  subject: { CN: 'x.test' },
  issuer: { CN: 'Test CA' },
  valid_from: 'Jan 1 00:00:00 2024 GMT',
  valid_to: 'Jan 1 00:00:00 2030 GMT',
  bits: 2048,
  sigalg: 'sha256WithRSAEncryption',
  ...overrides,
});

test('an expired certificate is critical', () => {
  const findings = [];
  tlsInternals.checkCertificate(
    { certificate: cert({ valid_to: 'Jan 1 00:00:00 2025 GMT' }), authorized: false, authorizationError: 'CERT_HAS_EXPIRED' },
    'x.test',
    findings,
  );
  assert.equal(findings.length, 1, 'expiry should not also report an untrusted chain');
  assert.equal(findings[0].severity, 'critical');
});

test('a hostname mismatch is reported distinctly from a self-signed cert', () => {
  const mismatch = [];
  tlsInternals.checkCertificate(
    { certificate: cert(), authorized: false, authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID' },
    'x.test',
    mismatch,
  );
  assert.ok(mismatch[0].title.includes('hostname'));

  const selfSigned = [];
  tlsInternals.checkCertificate(
    { certificate: cert(), authorized: false, authorizationError: 'self signed certificate' },
    'x.test',
    selfSigned,
  );
  assert.ok(selfSigned[0].title.includes('self-signed'));
});

test('weak keys and broken signature algorithms are reported', () => {
  const findings = [];
  tlsInternals.checkCertificate(
    { certificate: cert({ bits: 1024, sigalg: 'sha1WithRSAEncryption' }), authorized: true },
    'x.test',
    findings,
  );
  assert.equal(findings.length, 2);
  assert.deepEqual(new Set(ids(findings)), new Set(['high']));
});

test('a healthy certificate produces no findings', () => {
  const findings = [];
  tlsInternals.checkCertificate({ certificate: cert(), authorized: true }, 'x.test', findings);
  assert.deepEqual(findings, []);
});

test('weak ciphers are flagged and modern ones are not', () => {
  const weak = [];
  tlsInternals.checkNegotiatedCipher({ cipher: { name: 'ECDHE-RSA-DES-CBC3-SHA' } }, weak);
  assert.equal(weak.length, 1);

  const modern = [];
  tlsInternals.checkNegotiatedCipher({ cipher: { name: 'TLS_AES_256_GCM_SHA384' } }, modern);
  assert.deepEqual(modern, []);
});
