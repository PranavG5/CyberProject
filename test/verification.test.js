/**
 * Domain verification tests.
 *
 * Verification is what makes a public instance defensible, so the properties
 * worth pinning down are the ones an attacker would attack: can a token be
 * predicted without the secret, can a grant be forged or widened, and does a
 * grant for one domain leak into another.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import * as verification from '../server/lib/verification.js';

const SECRET = 'test-secret-at-least-sixteen-chars-long';

/**
 * Run a body with a chosen secret in the environment.
 *
 * The module reads the secret at point of use rather than capturing it at
 * import, so the environment has to hold during the call — not merely while
 * the import happens.
 */
async function withSecret(secret, body) {
  const previous = process.env.SENTINEL_SECRET;
  if (secret === null) delete process.env.SENTINEL_SECRET;
  else process.env.SENTINEL_SECRET = secret;
  try {
    return await body(verification);
  } finally {
    if (previous === undefined) delete process.env.SENTINEL_SECRET;
    else process.env.SENTINEL_SECRET = previous;
  }
}

test('a challenge token is stable across calls', async () => {
  await withSecret(SECRET, (v) => {
    assert.equal(v.tokenFor('example.com'), v.tokenFor('example.com'));
  });
});

test('tokens differ per domain', async () => {
  await withSecret(SECRET, (v) => {
    assert.notEqual(v.tokenFor('example.com'), v.tokenFor('example.org'));
  });
});

test('a token cannot be reproduced without the secret', async () => {
  const mine = await withSecret(SECRET, (v) => v.tokenFor('example.com'));
  const theirs = await withSecret('a-completely-different-secret-value', (v) =>
    v.tokenFor('example.com'),
  );
  assert.notEqual(mine, theirs);
});

test('a challenge is scoped to the registrable domain', async () => {
  await withSecret(SECRET, (v) => {
    const challenge = v.challengeFor('deep.sub.example.com');
    assert.equal(challenge.domain, 'example.com');
    assert.equal(challenge.dns.name, '_sentinel.example.com');
    assert.ok(challenge.dns.value.startsWith('sentinel-verify='));
    assert.equal(challenge.file.contents, challenge.token);
  });
});

test('verification is unavailable without a configured secret', async () => {
  await withSecret(null, (v) => {
    assert.equal(v.verificationAvailable(), false);
    assert.throws(() => v.tokenFor('example.com'), /SENTINEL_SECRET/);
    // And it must not silently accept a grant it cannot check.
    assert.deepEqual(v.readGrant('anything.atall'), []);
  });
});

test('a short secret is treated as no secret', async () => {
  await withSecret('tooshort', (v) => {
    assert.equal(v.verificationAvailable(), false);
  });
});

test('a grant round-trips and covers subdomains of what was proven', async () => {
  await withSecret(SECRET, (v) => {
    const domains = v.readGrant(v.issueGrant(['example.com']));
    assert.deepEqual(domains, ['example.com']);
    assert.equal(v.grantCovers(domains, 'www.example.com'), true);
    assert.equal(v.grantCovers(domains, 'api.deep.example.com'), true);
  });
});

test('a grant does not cover a domain that was never proven', async () => {
  await withSecret(SECRET, (v) => {
    const domains = v.readGrant(v.issueGrant(['example.com']));
    assert.equal(v.grantCovers(domains, 'example.org'), false);
    assert.equal(v.grantCovers(domains, 'notexample.com'), false);
  });
});

test('a tampered grant payload is rejected', async () => {
  await withSecret(SECRET, (v) => {
    const grant = v.issueGrant(['example.com']);
    const signature = grant.slice(grant.lastIndexOf('.') + 1);
    const forged = Buffer.from(
      JSON.stringify({ d: ['victim.com'], e: Date.now() + 60_000 }),
    ).toString('base64url');
    assert.deepEqual(v.readGrant(`${forged}.${signature}`), []);
  });
});

test('a tampered signature is rejected', async () => {
  await withSecret(SECRET, (v) => {
    const grant = v.issueGrant(['example.com']);
    const payload = grant.slice(0, grant.lastIndexOf('.'));
    assert.deepEqual(v.readGrant(`${payload}.AAAAAAAA`), []);
  });
});

test('a grant signed with another secret is rejected', async () => {
  const forgedElsewhere = await withSecret('some-other-secret-long-enough-x', (v) =>
    v.issueGrant(['victim.com']),
  );
  await withSecret(SECRET, (v) => {
    assert.deepEqual(v.readGrant(forgedElsewhere), []);
  });
});

test('an expired grant is rejected', async () => {
  await withSecret(SECRET, (v) => {
    // Correctly signed, but already lapsed: only the expiry differs from a
    // grant issueGrant would produce.
    const payload = Buffer.from(
      JSON.stringify({ d: ['example.com'], e: Date.now() - 1000 }),
    ).toString('base64url');
    const signature = crypto
      .createHmac('sha256', SECRET)
      .update(payload)
      .digest()
      .toString('base64url');
    assert.deepEqual(v.readGrant(`${payload}.${signature}`), []);
  });
});

test('malformed grants are rejected rather than throwing', async () => {
  await withSecret(SECRET, (v) => {
    for (const value of ['', 'nodot', '.', 'a.b.c', 'null.null', undefined, null, 42]) {
      assert.deepEqual(v.readGrant(value), [], String(value));
    }
  });
});

test('grants accumulate without losing earlier domains', async () => {
  await withSecret(SECRET, (v) => {
    const first = v.readGrant(v.issueGrant(['a.com']));
    const second = v.readGrant(v.issueGrant(['b.com'], first));
    assert.deepEqual([...second].sort(), ['a.com', 'b.com']);
  });
});

test('cookie parsing handles encoding and stray segments', () => {
  const jar = verification.parseCookies('theme=dark; sentinel_grant=abc%3Ddef; broken; x=1');
  assert.equal(jar.sentinel_grant, 'abc=def');
  assert.equal(jar.theme, 'dark');
});

test('the grant cookie is scoped defensively', async () => {
  await withSecret(SECRET, (v) => {
    const cookie = v.grantCookie(v.issueGrant(['example.com']));
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Lax/);
    assert.match(cookie, /Secure/);
    assert.match(cookie, /Path=\//);
  });
});
