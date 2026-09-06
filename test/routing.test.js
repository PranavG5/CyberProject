/**
 * Serverless routing tests.
 *
 * These exist because of a bug that no unit test could have caught and no log
 * revealed: a single `api/[...path].js` catch-all matched only one path
 * segment on Vercel, so every nested route returned the platform's own 404
 * before the function ran. Locally everything passed, because the local server
 * routes on req.url and never consults the api/ directory at all.
 *
 * The invariant worth enforcing is simply that the two agree: every route the
 * router serves must have a file the platform will route to.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Every '/api/...' path the router compares against. */
function routerPaths() {
  const source = fs.readFileSync(path.join(root, 'server/app.js'), 'utf8');
  return [...source.matchAll(/pathname === '(\/api\/[^']+)'/g)].map((match) => match[1]).sort();
}

/** Every route the api/ directory exposes, as Vercel derives them. */
function deployedRoutes() {
  const base = path.join(root, 'api');
  const found = [];

  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) {
        const relative = path.relative(base, full).replace(/\.js$/, '').split(path.sep).join('/');
        found.push(`/api/${relative}`);
      }
    }
  };

  walk(base);
  return found.sort();
}

test('every router endpoint has a deployable function file', () => {
  const missing = routerPaths().filter((route) => !deployedRoutes().includes(route));
  assert.deepEqual(
    missing,
    [],
    `these routes work locally but would 404 when deployed: ${missing.join(', ')}`,
  );
});

test('no function file exists without a route to serve', () => {
  const orphans = deployedRoutes().filter((route) => !routerPaths().includes(route));
  assert.deepEqual(orphans, [], `unreachable function files: ${orphans.join(', ')}`);
});

test('no catch-all route file is relied on', () => {
  // A bracketed filename is the shape that silently failed. Explicit files only.
  const bracketed = deployedRoutes().filter((route) => route.includes('['));
  assert.deepEqual(bracketed, [], 'catch-all routing does not reliably match nested paths');
});

test('nested routes are covered, not just single-segment ones', () => {
  const nested = routerPaths().filter((route) => route.split('/').length > 3);
  assert.ok(nested.length > 0, 'expected the router to serve nested paths');
  for (const route of nested) {
    assert.ok(deployedRoutes().includes(route), `${route} has no function file`);
  }
});

test('each function file delegates to the shared handler', () => {
  const base = path.join(root, 'api');
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) {
        const source = fs.readFileSync(full, 'utf8');
        assert.match(source, /server\/vercel\.js/, `${entry.name} does not use the shared handler`);
        assert.match(source, /export default handler/, `${entry.name} exports no handler`);
      }
    }
  };
  walk(base);
});
