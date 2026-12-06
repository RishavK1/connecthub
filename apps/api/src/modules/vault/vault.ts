import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

export type CredentialContext = { credentialId: string; workspaceId: string; projectId: string; provider: string; schemaVersion: number };
export type Envelope = { ciphertext: Buffer; nonce: Buffer; tag: Buffer; wrapped_dek: Buffer; key_id: string; version: number; schema_version: number };
export interface KeyWrapper {
  wrap(dek: Buffer, context: CredentialContext): Promise<{ wrapped: Buffer; keyId: string }>;
  unwrap(wrapped: Buffer, keyId: string, context: CredentialContext): Promise<Buffer>;
}
function aad(context: CredentialContext) {
  return Buffer.from(JSON.stringify([context.schemaVersion, context.credentialId, context.workspaceId, context.projectId, context.provider]));
}
export function localKeyWrapper(masterKey: string, mode: string, keyId = 'local-v1'): KeyWrapper {
  if (mode !== 'local' || !/^[a-f0-9]{64}$/.test(masterKey)) throw new Error('Local vault requires explicit local profile and generated master key.');
  if (!/^[a-z0-9][a-z0-9-]{2,31}$/.test(keyId)) throw new Error('Local vault key identifier is invalid.');
  const master = Buffer.from(masterKey, 'hex');
  return {
    async wrap(dek, context) {
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', master, nonce);
      cipher.setAAD(aad(context));
      const encrypted = Buffer.concat([cipher.update(dek), cipher.final()]);
      return { keyId, wrapped: Buffer.concat([nonce, cipher.getAuthTag(), encrypted]) };
    },
    async unwrap(wrapped, suppliedKeyId, context) {
      if (suppliedKeyId !== keyId || wrapped.length !== 60) throw new Error('Invalid wrapped key');
      const cipher = createDecipheriv('aes-256-gcm', master, wrapped.subarray(0, 12));
      cipher.setAAD(aad(context)); cipher.setAuthTag(wrapped.subarray(12, 28));
      return Buffer.concat([cipher.update(wrapped.subarray(28)), cipher.final()]);
    },
  };
}
export function credentialVault(wrapper: KeyWrapper) {
  return {
    async encrypt(value: unknown, context: CredentialContext): Promise<Envelope> {
      const plaintext = Buffer.from(JSON.stringify(value));
      if (plaintext.length > 65536) throw new Error('Credential too large');
      const dek = randomBytes(32);
      try {
        const nonce = randomBytes(12);
        const cipher = createCipheriv('aes-256-gcm', dek, nonce);
        cipher.setAAD(aad(context));
        const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
        const key = await wrapper.wrap(dek, context);
        return { ciphertext, nonce, tag: cipher.getAuthTag(), wrapped_dek: key.wrapped, key_id: key.keyId, version: 1, schema_version: context.schemaVersion };
      } finally { dek.fill(0); plaintext.fill(0); }
    },
    async decrypt(envelope: Envelope, context: CredentialContext): Promise<unknown> {
      if (envelope.nonce.length !== 12 || envelope.tag.length !== 16 || envelope.schema_version !== context.schemaVersion) throw new Error('Invalid credential envelope');
      const dek = await wrapper.unwrap(envelope.wrapped_dek, envelope.key_id, context);
      let plaintext: Buffer | undefined;
      try {
        if (dek.length !== 32) throw new Error('Invalid data key');
        const cipher = createDecipheriv('aes-256-gcm', dek, envelope.nonce);
        cipher.setAAD(aad(context)); cipher.setAuthTag(envelope.tag);
        plaintext = Buffer.concat([cipher.update(envelope.ciphertext), cipher.final()]);
        return JSON.parse(plaintext.toString('utf8')) as unknown;
      } finally { dek.fill(0); plaintext?.fill(0); }
    },
  };
}
