import { createCipheriv, createDecipheriv, randomBytes, scrypt } from 'node:crypto';

const format = 'connecthub-vault-backup-v1';
const aad = Buffer.from(`${format}:scrypt-N32768-r8-p1:aes-256-gcm`);
function derive(password: string, salt: Buffer): Promise<Buffer> {
  if (password.length < 12 || password.length > 1024) throw new Error('Use a backup password of 12–1024 characters');
  return new Promise((resolve, reject) => scrypt(password, salt, 32,
    { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }, (error, key) => error ? reject(error) : resolve(key)));
}
export async function encryptVaultBackup(plaintext: Buffer, password: string): Promise<Buffer> {
  if (!plaintext.length || plaintext.length > 8192) throw new Error('Invalid vault backup size');
  const salt = randomBytes(32), iv = randomBytes(12);
  const key = await derive(password, salt);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.from(JSON.stringify({ format, salt: salt.toString('base64'), iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') }) + '\n');
  } finally { key.fill(0); }
}
export async function decryptVaultBackup(bytes: Buffer, password: string): Promise<Buffer> {
  if (bytes.length > 16384) throw new Error('Invalid vault backup size');
  const data: unknown = JSON.parse(bytes.toString('utf8'));
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Invalid backup format');
  const fields = data as Record<string, unknown>;
  if (fields.format !== format || Object.keys(fields).sort().join(',') !== 'ciphertext,format,iv,salt,tag') throw new Error('Invalid backup format');
  const decode = (name: string, length?: number) => {
    const value = fields[name];
    if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new Error('Invalid backup encoding');
    const decoded = Buffer.from(value, 'base64');
    if (length !== undefined ? decoded.length !== length : !decoded.length || decoded.length > 8192) throw new Error('Invalid backup field size');
    return decoded;
  };
  const salt = decode('salt', 32), iv = decode('iv', 12), tag = decode('tag', 16), ciphertext = decode('ciphertext');
  const key = await derive(password, salt);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad); decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } finally { key.fill(0); }
}
