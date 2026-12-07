import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encryptVaultBackup, decryptVaultBackup } from '../../scripts/vault-backup.ts';

test('vault backup round-trip uses independent randomness, hides plaintext and rejects wrong password or modified fields', async () => {
  const plaintext = Buffer.from('synthetic-versioned-vault-keyring');
  const password = 'synthetic backup password';
  const first = await encryptVaultBackup(plaintext, password), second = await encryptVaultBackup(plaintext, password);
  assert.notDeepEqual(first, second);
  assert.equal(first.includes(plaintext), false);
  assert.deepEqual(await decryptVaultBackup(first, password), plaintext);
  await assert.rejects(() => decryptVaultBackup(first, 'different backup password'));
  for (const field of ['salt', 'iv', 'tag', 'ciphertext']) {
    const modified = JSON.parse(first.toString());
    const bytes = Buffer.from(modified[field], 'base64'); bytes[0] = bytes[0]! ^ 1;
    modified[field] = bytes.toString('base64');
    await assert.rejects(() => decryptVaultBackup(Buffer.from(JSON.stringify(modified)), password));
  }
  await assert.rejects(() => encryptVaultBackup(plaintext, 'short'));
  await assert.rejects(() => decryptVaultBackup(Buffer.alloc(16385), password));
  const changed = JSON.parse(first.toString()); changed.format = 'unexpected';
  await assert.rejects(() => decryptVaultBackup(Buffer.from(JSON.stringify(changed)), password));
});
