/** Target URL parsing tests. */

import test from 'node:test';
import assert from 'node:assert/strict';

import { parseTarget, InvalidTargetError } from '../server/lib/target.js';

test('bare hostnames default to https', () => {
  const target = parseTarget('example.com');
  assert.equal(target.origin, 'https://example.com');
  assert.equal(target.isHttps, true);
  assert.equal(target.port, 443);
});

test('explicit scheme and port are preserved', () => {
  const target = parseTarget('http://example.com:8080/app');
  assert.equal(target.isHttps, false);
  assert.equal(target.port, 8080);
});

test('fragments are stripped', () => {
  assert.equal(parseTarget('https://example.com/a#secret').url.toString(), 'https://example.com/a');
});

test('internationalized domains are converted to punycode', () => {
  assert.equal(parseTarget('https://例え.jp').hostname, 'xn--r8jz45g.jp');
});

test('non-http schemes are rejected', () => {
  for (const value of ['ftp://example.com', 'file:///etc/passwd', 'gopher://example.com']) {
    assert.throws(() => parseTarget(value), InvalidTargetError, value);
  }
});

test('embedded credentials are rejected', () => {
  assert.throws(() => parseTarget('https://admin:hunter2@example.com'), InvalidTargetError);
});

test('hidden characters that could smuggle a different host are rejected', () => {
  // A zero-width space between "exam" and "ple": the URL parser strips it
  // silently, so the string that validates is not the host that gets fetched.
  assert.throws(() => parseTarget('exam​ple.com'), InvalidTargetError);
  assert.throws(() => parseTarget('exa mple.com'), InvalidTargetError);
  assert.throws(() => parseTarget('exam\u00a0ple.com'), InvalidTargetError);
});

test('surrounding whitespace is trimmed rather than rejected', () => {
  // Leading and trailing blanks come from copy-paste and are unambiguous: the
  // trimmed string is exactly what gets scanned, so there is nothing to smuggle.
  assert.equal(parseTarget('  example.com  ').origin, 'https://example.com');
});

test('single-label hostnames are rejected as probable typos', () => {
  assert.throws(() => parseTarget('intranet'), InvalidTargetError);
});

test('empty input is rejected', () => {
  assert.throws(() => parseTarget('   '), InvalidTargetError);
  assert.throws(() => parseTarget(undefined), InvalidTargetError);
});

/* ------------------------------------------------------------- local mode */

test('local hostnames are refused unless local targets are permitted', () => {
  assert.throws(() => parseTarget('localhost:3000'), InvalidTargetError);
  assert.equal(
    parseTarget('localhost:3000', { allowPrivate: true }).url.toString(),
    'http://localhost:3000/',
  );
});

test('local targets default to http, because dev servers rarely have TLS', () => {
  const options = { allowPrivate: true };
  assert.equal(parseTarget('localhost:5173', options).isHttps, false);
  assert.equal(parseTarget('127.0.0.1:8080', options).isHttps, false);
  assert.equal(parseTarget('192.168.1.50', options).isHttps, false);
});

test('an explicit scheme always wins over the local-host guess', () => {
  assert.equal(parseTarget('https://localhost:8443', { allowPrivate: true }).isHttps, true);
});

test('public targets still default to https', () => {
  assert.equal(parseTarget('example.com', { allowPrivate: true }).isHttps, true);
});

test('isLocal marks local and private targets', () => {
  const options = { allowPrivate: true };
  for (const value of ['localhost:3000', '127.0.0.1', '192.168.1.5', '10.0.0.1', '[::1]:3000']) {
    assert.equal(parseTarget(value, options).isLocal, true, `${value} should be local`);
  }
  for (const value of ['example.com', '8.8.8.8']) {
    assert.equal(parseTarget(value, options).isLocal, false, `${value} should not be local`);
  }
});
