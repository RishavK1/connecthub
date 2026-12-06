import { test } from 'node:test';
import assert from 'node:assert/strict';
import { kmsKeyWrapper } from '../../apps/api/src/modules/vault/kms.ts';
import { credentialVault } from '../../apps/api/src/modules/vault/vault.ts';
const keyArn = 'arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789abc';
const context = { credentialId: 'credential', workspaceId: 'tenant', projectId: 'project', provider: 'github', schemaVersion: 1 };
test('KMS adapter sends exact key/context and fails closed for wrong key, AAD or missing KMS', async () => {
  const keys = new Map<string, { key: Buffer; context: unknown }>();
  let index = 0;
  const wrapper = kmsKeyWrapper({ mode: 'live-test', region: 'us-east-1', keyArn, boundary: {
    async encrypt(command) {
      assert.equal(command.input.KeyId, keyArn);
      assert.equal(command.input.EncryptionAlgorithm, 'SYMMETRIC_DEFAULT');
      const ref = String(++index); keys.set(ref, { key: Buffer.from(command.input.Plaintext as Uint8Array), context: command.input.EncryptionContext });
      return { CiphertextBlob: Buffer.from(ref), KeyId: keyArn, EncryptionAlgorithm: 'SYMMETRIC_DEFAULT', $metadata: {} };
    },
    async decrypt(command) {
      const saved = keys.get(Buffer.from(command.input.CiphertextBlob as Uint8Array).toString());
      assert.ok(saved); assert.deepEqual(command.input.EncryptionContext, saved.context);
      return { Plaintext: Buffer.from(saved.key), KeyId: keyArn, EncryptionAlgorithm: 'SYMMETRIC_DEFAULT', $metadata: {} };
    },
  } });
  const vault = credentialVault(wrapper);
  const envelope = await vault.encrypt({ token: 'never-a-live-token' }, context);
  assert.deepEqual(await vault.decrypt(envelope, context), { token: 'never-a-live-token' });
  await assert.rejects(() => vault.decrypt(envelope, { ...context, workspaceId: 'other' }), { code: 'UNAVAILABLE' });
  await assert.rejects(() => vault.decrypt({ ...envelope, key_id: 'unapproved-key' }, context), { code: 'UNAVAILABLE' });
  const failed = kmsKeyWrapper({ mode: 'production', region: 'us-east-1', keyArn, boundary: {
    async encrypt() { throw new Error('sensitive AWS diagnostic'); }, async decrypt() { throw new Error('sensitive AWS diagnostic'); },
  } });
  await assert.rejects(() => failed.wrap(Buffer.alloc(32), context), { code: 'UNAVAILABLE' });
  await assert.rejects(() => failed.unwrap(Buffer.from('wrapped'), keyArn, context), { code: 'UNAVAILABLE' });
  assert.throws(() => kmsKeyWrapper({ mode: 'production', region: 'eu-west-1', keyArn }));
  assert.throws(() => kmsKeyWrapper({ mode: 'production', region: 'us-east-1', keyArn: 'alias/unpinned' }));
});
