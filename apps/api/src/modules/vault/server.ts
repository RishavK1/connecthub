import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { serverVaultKeys } from '../../../../../packages/config/src/index.ts';
import { AppError } from '../../../../../packages/contracts/src/index.ts';
import type { CredentialContext, KeyWrapper } from './vault.ts';

// Explicit owner-selected alternative to KMS. Never a fallback for KMS failure.
// Master keys belong only in protected API-server config, not the database.
export function serverKeyWrapper(options: { mode: string; keyring: string; activeKeyId: string }): KeyWrapper {
  if (!['live-test', 'production'].includes(options.mode)) throw new Error('Server vault requires explicit nonlocal profile');
  const keys = serverVaultKeys(options.keyring, options.activeKeyId);
  const aad = (context: CredentialContext) => Buffer.from(JSON.stringify([
    'connecthub-server-dek-v1', context.schemaVersion, context.credentialId,
    context.workspaceId, context.projectId, context.provider,
  ]));
  return {
    async wrap(dek, context) {
      if (dek.length !== 32) throw new Error('Invalid data key size');
      const key = Buffer.from(keys[options.activeKeyId]!, 'hex');
      try {
        const nonce = randomBytes(12);
        const cipher = createCipheriv('aes-256-gcm', key, nonce);
        cipher.setAAD(aad(context));
        const encrypted = Buffer.concat([cipher.update(dek), cipher.final()]);
        return { keyId: options.activeKeyId, wrapped: Buffer.concat([nonce, cipher.getAuthTag(), encrypted]) };
      } catch { throw new AppError('UNAVAILABLE', 'Credential encryption unavailable. No plaintext credential was saved.', 503); }
      finally { key.fill(0); }
    },
    async unwrap(wrapped, keyId, context) {
      if (!Object.hasOwn(keys, keyId) || wrapped.length !== 60) throw new AppError('UNAVAILABLE', 'Credential key unavailable.', 503);
      const key = Buffer.from(keys[keyId]!, 'hex');
      try {
        const cipher = createDecipheriv('aes-256-gcm', key, wrapped.subarray(0, 12));
        cipher.setAAD(aad(context)); cipher.setAuthTag(wrapped.subarray(12, 28));
        return Buffer.concat([cipher.update(wrapped.subarray(28)), cipher.final()]);
      } catch { throw new AppError('UNAVAILABLE', 'Credential decryption unavailable. Restore the matching vault key before retrying.', 503); }
      finally { key.fill(0); }
    },
  };
}
