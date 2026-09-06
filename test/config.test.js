/**
 * Configuration mode tests.
 *
 * Local mode decides whether the SSRF protections are on, so the matrix that
 * selects it is worth pinning down explicitly.
 */

import test from 'node:test';
import assert from 'node:assert/strict';

/** Load a fresh copy of the config module under a given environment. */
async function loadConfig(env) {
  const saved = {};
  for (const [key, value] of Object.entries(env)) {
    saved[key] = process.env[key];
    process.env[key] = value;
  }
  try {
    const module = await import(`../server/config.js?case=${encodeURIComponent(JSON.stringify(env))}`);
    return module.config;
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

test('binding to loopback enables local mode and private targets', async () => {
  for (const host of ['127.0.0.1', '::1', 'localhost']) {
    const config = await loadConfig({ HOST: host });
    assert.equal(config.localMode, true, host);
    assert.equal(config.allowPrivateTargets, true, host);
  }
});

test('binding to a reachable address disables private targets', async () => {
  for (const host of ['0.0.0.0', '10.1.2.3', '192.168.0.10']) {
    const config = await loadConfig({ HOST: host });
    assert.equal(config.localMode, false, host);
    assert.equal(config.allowPrivateTargets, false, host);
  }
});

test('the environment variable overrides the default in both directions', async () => {
  const openedUp = await loadConfig({ HOST: '0.0.0.0', ALLOW_PRIVATE_TARGETS: 'true' });
  assert.equal(openedUp.allowPrivateTargets, true);

  const lockedDown = await loadConfig({ HOST: '127.0.0.1', ALLOW_PRIVATE_TARGETS: 'false' });
  assert.equal(lockedDown.localMode, true);
  assert.equal(lockedDown.allowPrivateTargets, false);
});

test('a hosting platform forces the SSRF protections back on', async () => {
  // The trap this guards: a serverless platform sets no HOST, so the loopback
  // default would otherwise conclude "developer laptop" and hand every visitor
  // on the internet access to private address space and instance metadata.
  for (const marker of ['VERCEL', 'NETLIFY', 'AWS_LAMBDA_FUNCTION_NAME', 'K_SERVICE']) {
    const config = await loadConfig({ [marker]: '1' });
    assert.equal(config.hosted, true, marker);
    assert.equal(config.localMode, false, marker);
    assert.equal(config.allowPrivateTargets, false, marker);
  }
});

test('a loopback HOST cannot re-enable local mode on a hosting platform', async () => {
  const config = await loadConfig({ VERCEL: '1', HOST: '127.0.0.1' });
  assert.equal(config.localMode, false);
  assert.equal(config.allowPrivateTargets, false);
});

test('the ordinary override is ignored on a hosting platform', async () => {
  const config = await loadConfig({ VERCEL: '1', ALLOW_PRIVATE_TARGETS: 'true' });
  assert.equal(config.allowPrivateTargets, false);
});

test('the explicitly-named unsafe override still works for lab deployments', async () => {
  const config = await loadConfig({ VERCEL: '1', ALLOW_PRIVATE_TARGETS_UNSAFE: 'true' });
  assert.equal(config.allowPrivateTargets, true);
});

test('scan budgets shrink to fit a function timeout when hosted', async () => {
  const laptop = await loadConfig({});
  const hosted = await loadConfig({ VERCEL: '1' });
  assert.ok(hosted.scan.maxDurationMs < laptop.scan.maxDurationMs);
  assert.ok(hosted.scan.maxRequests < laptop.scan.maxRequests);
  // Must leave room under the 60s function ceiling declared in vercel.json.
  assert.ok(hosted.scan.maxDurationMs < 60_000);
});

test('active testing is allowed on a laptop and off on a bare hosted instance', async () => {
  const laptop = await loadConfig({});
  assert.equal(laptop.active.allowed, true);

  const hosted = await loadConfig({ VERCEL: '1' });
  assert.equal(hosted.active.allowed, false, 'a public honor-system instance must not run active for anyone');
  assert.equal(hosted.active.unverifiedHosted, false);
});

test('verification enables active on a hosted instance (per verified domain)', async () => {
  const hosted = await loadConfig({ VERCEL: '1', REQUIRE_VERIFICATION: 'true' });
  assert.equal(hosted.active.allowed, true);
  assert.equal(hosted.active.unverifiedHosted, false);
});

test('the explicit override opens active to everyone on a hosted instance', async () => {
  const hosted = await loadConfig({ VERCEL: '1', ALLOW_ACTIVE_UNVERIFIED: 'true' });
  assert.equal(hosted.active.allowed, true);
  assert.equal(hosted.active.unverifiedHosted, true);
});

test('active scans get a larger request budget than passive scans', async () => {
  const config = await loadConfig({});
  assert.ok(config.active.maxRequests > config.scan.maxRequests);
});
