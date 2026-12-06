import { parseConfig } from '../packages/config/src/index.ts';
import { createPool } from '../packages/database/src/index.ts';
import { localKeyWrapper } from '../apps/api/src/modules/vault/vault.ts';
import { rewrapCredentialBatch } from '../apps/api/src/modules/vault/rotation.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local') throw new Error('KMS-backed rotation requires reviewed AWS configuration and is not implemented here.');
const oldKey = process.env.VAULT_OLD_MASTER_KEY ?? config.LOCAL_VAULT_MASTER_KEY;
const newKey = process.env.VAULT_NEW_MASTER_KEY ?? '';
const newKeyId = process.env.VAULT_NEW_KEY_ID ?? '';
const confirmation = process.env.CONFIRM_ROTATE_VAULT ?? '';
if (oldKey !== config.LOCAL_VAULT_MASTER_KEY) throw new Error('VAULT_OLD_MASTER_KEY must match the active LOCAL_VAULT_MASTER_KEY.');
if (!/^[a-f0-9]{64}$/.test(newKey) || newKey === oldKey) throw new Error('VAULT_NEW_MASTER_KEY must be a new generated 32-byte hex key.');
if (!/^[a-z0-9][a-z0-9-]{2,31}$/.test(newKeyId) || newKeyId === config.LOCAL_VAULT_KEY_ID) throw new Error('VAULT_NEW_KEY_ID must be a new identifier.');
if (confirmation !== 'ROTATE LOCAL VAULT') throw new Error('Set CONFIRM_ROTATE_VAULT="ROTATE LOCAL VAULT" to rewrap every local credential.');
const oldWrapper = localKeyWrapper(oldKey, 'local', config.LOCAL_VAULT_KEY_ID);
const newWrapper = localKeyWrapper(newKey, 'local', newKeyId);
const db = createPool(config.DATABASE_URL);
let examined = 0; let rotated = 0; let conflicts = 0;
try {
  const workspaces = await db.query<{ workspace_id: string }>('SELECT DISTINCT workspace_id FROM credentials ORDER BY workspace_id');
  for (const { workspace_id: workspaceId } of workspaces.rows) {
    // Bounded per workspace and stops rather than looping on a concurrent record.
    for (let pass = 0; pass < 10_000; pass++) {
      const batch = await rewrapCredentialBatch(db, oldWrapper, newWrapper, { workspaceId, oldKeyId: config.LOCAL_VAULT_KEY_ID, limit: 100 });
      examined += batch.examined; rotated += batch.rotated; conflicts += batch.conflicts;
      if (batch.examined === 0 || batch.rotated === 0) break;
    }
  }
  const remaining = await db.query('SELECT count(*)::int AS n FROM credentials WHERE key_id=$1', [config.LOCAL_VAULT_KEY_ID]);
  if (Number(remaining.rows[0].n) !== 0) throw new Error(`Rotation incomplete: ${remaining.rows[0].n} credentials still use the old key. Old key remains active.`);
  console.log(`Vault rewrap complete: ${examined} examined, ${rotated} rotated, ${conflicts} concurrent conflicts. All credentials use the new key identifier.`);
  console.log('Next: set LOCAL_VAULT_MASTER_KEY and LOCAL_VAULT_KEY_ID to the new values in ignored .env, remove old rotation variables, then restart the API and run pnpm doctor.');
} catch (error) {
  console.error(`Vault rotation stopped: ${error instanceof Error ? error.message : 'unknown error'}. Some credentials may use the old key; do not remove the old key.`);
  process.exitCode = 1;
} finally { await db.end(); }
