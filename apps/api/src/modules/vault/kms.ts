import type { KMSClient, EncryptCommand, DecryptCommand, EncryptCommandOutput, DecryptCommandOutput } from '@aws-sdk/client-kms';
import type { CredentialContext, KeyWrapper } from './vault.ts';
import { AppError } from '../../../../../packages/contracts/src/index.ts';

type KmsBoundary = {
  encrypt(command: EncryptCommand, signal: AbortSignal): Promise<EncryptCommandOutput>;
  decrypt(command: DecryptCommand, signal: AbortSignal): Promise<DecryptCommandOutput>;
};
const arnPattern = /^arn:(aws|aws-us-gov|aws-cn):kms:([a-z]{2}(?:-[a-z]+)+-\d):\d{12}:key\/[a-f0-9-]{36}$/;
function encryptionContext(context: CredentialContext): Record<string, string> {
  return {
    application: 'connecthub', credential: context.credentialId, workspace: context.workspaceId,
    project: context.projectId, provider: context.provider, schema: String(context.schemaVersion),
  };
}
export function kmsKeyWrapper(options: { mode: 'live-test' | 'production'; region: string; keyArn: string; decryptKeyArns?: string[]; boundary?: KmsBoundary }): KeyWrapper {
  const match = arnPattern.exec(options.keyArn);
  if (!match || match[2] !== options.region) throw new Error('KMS requires an exact regional key ARN, not an alias or endpoint.');
  const allowed = new Set([options.keyArn, ...(options.decryptKeyArns ?? [])]);
  if ([...allowed].some(arn => !arnPattern.test(arn))) throw new Error('Invalid KMS decryption key allowlist.');
  // No credentials argument: production uses official default task-role chain.
  // Local tests inject boundary; this constructor is never used by local app startup.
  let client: KMSClient | undefined;
  const getClient = async () => {
    if (!client) {
      const { KMSClient } = await import('@aws-sdk/client-kms');
      client = new KMSClient({ region: options.region, maxAttempts: 1, ignoreConfiguredEndpointUrls: true,
        requestHandler: { requestTimeout: 5_000, connectionTimeout: 2_000 } });
    }
    return client;
  };
  const boundary: KmsBoundary = options.boundary ?? {
    encrypt: async (command, signal) => (await getClient()).send(command, { abortSignal: signal }),
    decrypt: async (command, signal) => (await getClient()).send(command, { abortSignal: signal }),
  };
  return {
    async wrap(dek, context) {
      if (dek.length !== 32) throw new Error('Invalid data key size.');
      try {
        const { EncryptCommand } = await import('@aws-sdk/client-kms');
        const result = await boundary.encrypt(new EncryptCommand({ KeyId: options.keyArn, Plaintext: dek, EncryptionAlgorithm: 'SYMMETRIC_DEFAULT', EncryptionContext: encryptionContext(context) }), AbortSignal.timeout(5_000));
        if (!result.CiphertextBlob?.length || result.CiphertextBlob.length > 6144 || result.KeyId !== options.keyArn || result.EncryptionAlgorithm !== 'SYMMETRIC_DEFAULT') throw new Error('Invalid KMS encrypt response');
        return { wrapped: Buffer.from(result.CiphertextBlob), keyId: result.KeyId };
      } catch { throw new AppError('UNAVAILABLE', 'Credential encryption unavailable. No plaintext credential was saved.', 503); }
    },
    async unwrap(wrapped, keyId, context) {
      if (!allowed.has(keyId) || !wrapped.length || wrapped.length > 6144) throw new AppError('UNAVAILABLE', 'Credential key unavailable.', 503);
      let plaintext: Uint8Array | undefined;
      try {
        const { DecryptCommand } = await import('@aws-sdk/client-kms');
        const result = await boundary.decrypt(new DecryptCommand({ KeyId: keyId, CiphertextBlob: wrapped, EncryptionAlgorithm: 'SYMMETRIC_DEFAULT', EncryptionContext: encryptionContext(context) }), AbortSignal.timeout(5_000));
        plaintext = result.Plaintext;
        if (plaintext?.length !== 32 || result.KeyId !== keyId || result.EncryptionAlgorithm !== 'SYMMETRIC_DEFAULT') throw new Error('Invalid KMS decrypt response');
        return Buffer.from(plaintext);
      } catch { throw new AppError('UNAVAILABLE', 'Credential decryption unavailable. Reconnect only after service recovery.', 503); }
      finally { plaintext?.fill(0); }
    },
  };
}
