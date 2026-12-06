import { test } from 'node:test';
import assert from 'node:assert/strict';
import { issueLocalSession, verifyLocalSession } from '../../apps/api/src/modules/identity/local.ts';
import { bearer } from '../../apps/api/src/modules/identity/service.ts';
const secret = '3'.repeat(64);
test('local sessions bind one of two explicit identities and expire', () => {
  const now = Date.now();
  const alice = issueLocalSession('alice', secret, now);
  const bob = issueLocalSession('bob', secret, now);
  assert.equal(verifyLocalSession(alice, secret, now).sub, 'local:alice');
  assert.equal(verifyLocalSession(bob, secret, now).sub, 'local:bob');
  assert.throws(() => verifyLocalSession(alice, secret, now + 3601_000));
});
test('local sessions reject tamper, wrong key, extra segments and malformed input', () => {
  const token = issueLocalSession('alice', secret);
  for (const input of ['', 'x.y', token + '.extra', token.replace(/^./, 'X'), 'x'.repeat(5000)]) assert.throws(() => verifyLocalSession(input, secret));
  assert.throws(() => verifyLocalSession(token, '4'.repeat(64)));
});
test('bearer parsing rejects mixed credentials and query-like shapes', () => {
  assert.equal(bearer('Bearer opaque-token'), 'opaque-token');
  for (const value of [undefined, '', 'Basic secret', 'Bearer one, Bearer two', 'Bearer a b', 'Bearer ']) assert.throws(() => bearer(value));
});
