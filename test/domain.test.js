/** Registrable-domain tests. Verification grants are scoped by this. */

import test from 'node:test';
import assert from 'node:assert/strict';

import { registrableDomain } from '../server/lib/domain.js';

test('ordinary domains reduce to two labels', () => {
  assert.equal(registrableDomain('example.com'), 'example.com');
  assert.equal(registrableDomain('www.example.com'), 'example.com');
  assert.equal(registrableDomain('a.b.c.example.com'), 'example.com');
});

test('multi-part public suffixes are handled', () => {
  assert.equal(registrableDomain('example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('www.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('shop.example.com.au'), 'example.com.au');
});

test('platform subdomains are separate owners', () => {
  // Getting this wrong would let one GitHub Pages user verify a grant covering
  // every other site on the same suffix.
  assert.equal(registrableDomain('alice.github.io'), 'alice.github.io');
  assert.equal(registrableDomain('myapp.vercel.app'), 'myapp.vercel.app');
  assert.equal(registrableDomain('thing.pages.dev'), 'thing.pages.dev');
});

test('case and trailing dots are normalized', () => {
  assert.equal(registrableDomain('WWW.Example.COM.'), 'example.com');
});

test('short and empty inputs do not throw', () => {
  assert.equal(registrableDomain('localhost'), 'localhost');
  assert.equal(registrableDomain(''), '');
  assert.equal(registrableDomain(undefined), '');
});
