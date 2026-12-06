import { test } from 'node:test';
import assert from 'node:assert/strict';
import { credentialVault, localKeyWrapper } from '../../apps/api/src/modules/vault/vault.ts';
const context = { credentialId: 'credential', workspaceId: 'alice', projectId: 'default', provider: 'github', schemaVersion: 1 };
test('vault authenticates ciphertext, per-credential context and wrapping key', async () => {
  const vault = credentialVault(localKeyWrapper('1'.repeat(64), 'local'));
  const envelope = await vault.encrypt({ accessToken: 'sensitive-test-value' }, context);
  assert.deepEqual(await vault.decrypt(envelope, context), { accessToken: 'sensitive-test-value' });
  assert.ok(!envelope.ciphertext.includes('sensitive-test-value'));
  for (const mutation of [{ workspaceId: 'bob' }, { projectId: 'other' }, { credentialId: 'other' }, { provider: 'notion' }, { schemaVersion: 2 }]) {
    await assert.rejects(() => vault.decrypt(envelope, { ...context, ...mutation }));
  }
  const tampered = Buffer.from(envelope.ciphertext); tampered[0] = tampered[0]! ^ 1;
  await assert.rejects(() => vault.decrypt({ ...envelope, ciphertext: tampered }, context));
  await assert.rejects(() => vault.decrypt({ ...envelope, nonce: Buffer.alloc(11) }, context));
  await assert.rejects(() => credentialVault(localKeyWrapper('2'.repeat(64), 'local')).decrypt(envelope, context));
  const next = credentialVault(localKeyWrapper('2'.repeat(64), 'local', 'local-v2'));
  const nextEnvelope = await next.encrypt({ accessToken: 'next' }, context);
  assert.equal(nextEnvelope.key_id, 'local-v2');
  assert.deepEqual(await next.decrypt(nextEnvelope, context), { accessToken: 'next' });
  await assert.rejects(() => vault.decrypt(nextEnvelope, context));
});
test('local vault rejects invalid key identifiers', () => {
  for (const keyId of ['', 'A', 'has_underscore', '-leading', 'x'.repeat(33), 'UPPER']) assert.throws(() => localKeyWrapper('1'.repeat(64), 'local', keyId));
});
test('local vault cannot be constructed in a live profile', () => {
  assert.throws(() => localKeyWrapper('1'.repeat(64), 'production'));
  assert.throws(() => localKeyWrapper('default', 'local'));
});
