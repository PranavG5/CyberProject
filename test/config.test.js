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
