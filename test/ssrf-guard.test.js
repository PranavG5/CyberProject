/**
 * SSRF guard tests.
 *
 * This is the security boundary that stops the scanner being used to reach the
 * operator's own internal network, so the bypass techniques get explicit cases:
 * IPv4-mapped IPv6, 6to4 embedding, and the deprecated IPv4-compatible range
 * have each historically defeated naive allowlists.
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { classifyAddress, classifyHostname } from '../server/lib/ssrf-guard.js';

const BLOCKED = [
  ['127.0.0.1', 'IPv4 loopback'],
  ['127.1.2.3', 'anywhere in 127/8'],
  ['10.0.0.1', 'RFC1918 10/8'],
  ['172.16.0.1', 'RFC1918 172.16/12'],
  ['172.31.255.255', 'top of 172.16/12'],
  ['192.168.1.1', 'RFC1918 192.168/16'],
  ['169.254.169.254', 'cloud metadata endpoint'],
  ['100.64.0.1', 'carrier-grade NAT'],
  ['0.0.0.0', 'unspecified'],
  ['255.255.255.255', 'broadcast'],
  ['224.0.0.1', 'multicast'],
  ['240.0.0.1', 'reserved'],
  ['203.0.113.1', 'TEST-NET-3'],
  ['::1', 'IPv6 loopback'],
  ['fe80::1', 'IPv6 link-local'],
  ['fc00::1', 'IPv6 unique local'],
  ['fd00:1234::1', 'IPv6 unique local (fd)'],
  ['ff02::1', 'IPv6 multicast'],
  ['2001:db8::1', 'IPv6 documentation'],
  ['::ffff:127.0.0.1', 'IPv4-mapped loopback'],
  ['::ffff:10.0.0.1', 'IPv4-mapped private'],
  ['::ffff:169.254.169.254', 'IPv4-mapped metadata'],
  ['0:0:0:0:0:ffff:7f00:1', 'IPv4-mapped loopback, hex form'],
  ['2002:7f00:1::1', '6to4-embedded loopback'],
  ['2002:a00:1::1', '6to4-embedded private'],
  ['::1.2.3.4', 'deprecated IPv4-compatible'],
  ['64:ff9b::1.2.3.4', 'NAT64'],
];

const ALLOWED = [
  '8.8.8.8',
  '1.1.1.1',
  '172.32.0.1',
  '93.184.216.34',
  '2606:4700:4700::1111',
  '::ffff:8.8.8.8',
];

test('reserved and internal addresses are refused', () => {
  for (const [address, why] of BLOCKED) {
    const verdict = classifyAddress(address);
    assert.equal(verdict.safe, false, `${address} (${why}) should be blocked`);
    assert.ok(verdict.reason, `${address} should explain why it was blocked`);
  }
});

test('public addresses are permitted', () => {
  for (const address of ALLOWED) {
    assert.equal(classifyAddress(address).safe, true, `${address} should be allowed`);
  }
});

test('malformed input is refused rather than accepted', () => {
  for (const value of ['', 'not-an-ip', '1.2.3', '1.2.3.4.5', '999.1.1.1', '::gggg', '12345']) {
    assert.equal(classifyAddress(value).safe, false, `${value} should not be treated as safe`);
  }
});

test('internal hostnames are refused by name', () => {
  for (const host of [
    'localhost',
    'LOCALHOST',
    'metadata.google.internal',
    'host.docker.internal',
    'kubernetes.default',
    'printer.local',
    'db.internal',
    'thing.localhost',
  ]) {
    assert.equal(classifyHostname(host).safe, false, `${host} should be blocked`);
  }
});

test('ordinary public hostnames are permitted', () => {
  for (const host of ['example.com', 'sub.example.co.uk', 'my-app.example.io']) {
    assert.equal(classifyHostname(host).safe, true, `${host} should be allowed`);
  }
});

test('a trailing dot does not bypass the hostname rules', () => {
  assert.equal(classifyHostname('localhost.').safe, false);
});
