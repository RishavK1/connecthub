import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { parseEnv } from 'node:util';
import { serverVaultKeys } from '../packages/config/src/index.ts';
import { decryptVaultBackup } from './vault-backup.ts';
import { askBackupPassword } from './local-backup-password.ts';

try {
  const path = process.argv[2] ?? '.local/connecthub-vault-backup.enc';
  const source = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let encrypted: Buffer;
  try {
    const stat = await source.stat();
    if (!stat.isFile() || stat.size > 16384) throw new Error('Invalid backup file');
    encrypted = await source.readFile();
  } finally { await source.close(); }
  const plaintext = await decryptVaultBackup(encrypted, await askBackupPassword('verify'));
  try {
    const env = parseEnv(plaintext.toString('utf8'));
    if (env.VAULT_BACKEND !== 'server' || Object.keys(env).sort().join(',') !== 'SERVER_VAULT_ACTIVE_KEY_ID,SERVER_VAULT_KEYRING,VAULT_BACKEND') throw new Error('Invalid vault configuration');
    serverVaultKeys(env.SERVER_VAULT_KEYRING!, env.SERVER_VAULT_ACTIVE_KEY_ID!);
    console.log('Backup decrypts to a valid versioned server vault keyring. No plaintext saved or displayed. Nothing overwritten or activated.');
  } finally { plaintext.fill(0); }
} catch {
  console.error('Backup recovery verification failed or canceled. Check file and password locally; values suppressed.');
  process.exitCode = 1;
}
