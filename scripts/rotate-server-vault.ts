import { parseConfig, serverVaultKeys } from '../packages/config/src/index.ts';
import { createPool } from '../packages/database/src/index.ts';
import { serverKeyWrapper } from '../apps/api/src/modules/vault/server.ts';
import { rewrapCredentialBatch } from '../apps/api/src/modules/vault/rotation.ts';
const config = parseConfig(process.env);
if (!['live-test', 'production'].includes(config.APP_MODE) || config.VAULT_BACKEND !== 'server') throw new Error('Explicit server-vault live profile required');
const oldKeyId = process.env.VAULT_REWRAP_FROM_KEY_ID || '';
const keys = serverVaultKeys(config.SERVER_VAULT_KEYRING, config.SERVER_VAULT_ACTIVE_KEY_ID);
if (!Object.hasOwn(keys, oldKeyId) || oldKeyId === config.SERVER_VAULT_ACTIVE_KEY_ID) throw new Error('Retain the old key and select a different active key before rewrap');
const apply = process.argv.includes('--apply');
if (apply && process.env.CONFIRM_ROTATE_VAULT !== 'REWRAP SERVER VAULT') throw new Error('Reviewed CONFIRM_ROTATE_VAULT="REWRAP SERVER VAULT" required');
const wrapper = serverKeyWrapper({ mode: config.APP_MODE, keyring: config.SERVER_VAULT_KEYRING, activeKeyId: config.SERVER_VAULT_ACTIVE_KEY_ID });
const db = createPool(config.DATABASE_URL);
try {
  const before = Number((await db.query('SELECT count(*)::int AS n FROM credentials WHERE key_id=$1', [oldKeyId])).rows[0].n);
  console.log(`Credentials needing rewrap: ${before}. ${apply ? 'Applying bounded pass.' : 'Read-only preview; no changes.'}`);
  if (apply) {
    const workspaces = await db.query<{ workspace_id: string }>('SELECT DISTINCT workspace_id FROM credentials WHERE key_id=$1 ORDER BY workspace_id LIMIT 100', [oldKeyId]);
    let rotated = 0; let conflicts = 0;
    for (const row of workspaces.rows) {
      const result = await rewrapCredentialBatch(db, wrapper, wrapper, { workspaceId: row.workspace_id, oldKeyId, limit: 100 });
      rotated += result.rotated; conflicts += result.conflicts;
    }
    const remaining = Number((await db.query('SELECT count(*)::int AS n FROM credentials WHERE key_id=$1', [oldKeyId])).rows[0].n);
    console.log(`Rewrapped ${rotated}; concurrent conflicts ${conflicts}; remaining ${remaining}. Keep old keys while any record or retained backup needs them.`);
    if (remaining) process.exitCode = 1;
  }
} catch {
  console.error('Server vault rewrap stopped; values suppressed. Keep the complete old/new keyring and retry after recovery. No plaintext payload is saved.');
  process.exitCode = 1;
} finally { await db.end(); }
