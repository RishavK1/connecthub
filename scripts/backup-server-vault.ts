import { parseEnv } from 'node:util';
import { constants } from 'node:fs';
import { open, mkdir, readFile, writeFile } from 'node:fs/promises';
import { serverVaultKeys } from '../packages/config/src/index.ts';
import { encryptVaultBackup, decryptVaultBackup } from './vault-backup.ts';
import { askBackupPassword } from './local-backup-password.ts';

const output = '.local/connecthub-vault-backup.enc';
let stage = 'source validation';
try {
  if (process.platform !== 'darwin') throw new Error('This command requires the local macOS password dialog');
  const source = await open('.env.vault', constants.O_RDONLY | constants.O_NOFOLLOW);
  let plaintext: Buffer;
  try {
    const stat = await source.stat();
    if (!stat.isFile() || stat.size > 8192 || (stat.mode & 0o077) || stat.uid !== process.getuid?.()) throw new Error('Private vault file required');
    plaintext = await source.readFile();
  } finally { await source.close(); }
  const env = parseEnv(plaintext.toString('utf8'));
  if (env.VAULT_BACKEND !== 'server' || Object.keys(env).sort().join(',') !== 'SERVER_VAULT_ACTIVE_KEY_ID,SERVER_VAULT_KEYRING,VAULT_BACKEND') throw new Error('Vault-only configuration required');
  serverVaultKeys(env.SERVER_VAULT_KEYRING!, env.SERVER_VAULT_ACTIVE_KEY_ID!);
  await mkdir('.local', { recursive: true, mode: 0o700 });
  // Refuse an existing backup before prompting; never silently replace the recovery copy.
  const existing = await open(output, constants.O_RDONLY | constants.O_NOFOLLOW).then(file => file.close().then(() => true), error => {
    if (error.code === 'ENOENT') return false; throw error;
  });
  if (existing) throw new Error('Existing backup preserved');
  stage = 'local password entry';
  let password = await askBackupPassword('create');
  if (password.length < 12 || password.length > 1024) throw new Error('PASSWORD_LENGTH');
  let confirmation = await askBackupPassword('confirm');
  stage = 'password confirmation';
  if (password !== confirmation) throw new Error('PASSWORD_MISMATCH');
  stage = 'encryption and recovery verification';
  const encrypted = await encryptVaultBackup(plaintext, password);
  const restored = await decryptVaultBackup(encrypted, password);
  if (!restored.equals(plaintext)) throw new Error('Backup verification failed');
  restored.fill(0);
  stage = 'private backup write';
  await writeFile(output, encrypted, { flag: 'wx', mode: 0o600 });
  stage = 'saved backup recovery verification';
  const saved = await decryptVaultBackup(await readFile(output), password);
  if (!saved.equals(plaintext)) throw new Error('Saved backup verification failed');
  saved.fill(0); plaintext.fill(0); password = ''; confirmation = '';
  console.log('Encrypted vault backup saved and decrypted successfully for verification: .local/connecthub-vault-backup.enc');
  console.log('Copy this encrypted file to independent offline storage; keep its password separately. This local copy alone does not satisfy the independent-backup gate. No provider activated.');
} catch (error) {
  const code = error instanceof Error && ['LOCAL_PASSWORD_CANCELED', 'LOCAL_PASSWORD_TIMEOUT', 'LOCAL_PASSWORD_UNAVAILABLE', 'PASSWORD_LENGTH', 'PASSWORD_MISMATCH'].includes(error.message) ? error.message : 'CHECK_LOCAL_SETUP';
  console.error(`Backup not completed during ${stage}: ${code}. Existing files and running services preserved; values suppressed.`);
  process.exitCode = 1;
}
