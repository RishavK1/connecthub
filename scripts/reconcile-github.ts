import { parseConfig } from '../packages/config/src/index.ts';
import { createPool, transaction } from '../packages/database/src/index.ts';
import { credentialVault } from '../apps/api/src/modules/vault/vault.ts';
import { serverKeyWrapper } from '../apps/api/src/modules/vault/server.ts';
import { reconcileGithubAccounts } from '../apps/api/src/modules/oauth/github-accounts.ts';

// Explicit development maintenance; no provider network or user impersonation.
const config = parseConfig(process.env);
if (config.APP_MODE !== 'live-test' || config.DEVELOPMENT_ACCESS !== 'github-read-only' || config.VAULT_BACKEND !== 'server') throw new Error('Reviewed owner-only GitHub development profile required');
const apply = process.argv.includes('--apply');
const db = createPool(config.DATABASE_URL, 2);
const vault = credentialVault(serverKeyWrapper({ mode: config.APP_MODE, keyring: config.SERVER_VAULT_KEYRING, activeKeyId: config.SERVER_VAULT_ACTIVE_KEY_ID }));
try {
  const rows = (await db.query<{ user_id: string; workspace_id: string; project_id: string; clerk_subject: string }>(
    `SELECT DISTINCT u.id user_id,a.workspace_id,a.project_id,u.clerk_subject FROM connected_accounts a
     JOIN users u ON u.id=a.owner_user_id WHERE a.toolkit_slug='github' AND a.source='live'
     AND a.status IN ('active','needs_reauth','error') AND u.clerk_subject=ANY($1) ORDER BY a.workspace_id,a.project_id LIMIT 11`,
    [config.DEVELOPMENT_OWNER_SUBJECTS.split(',')],
  )).rows;
  if (rows.length > 10) throw new Error('Maintenance exceeds bounded project count');
  if (!apply) console.log(`Eligible owner projects: ${rows.length}. Preview only; use --apply after reviewing migration and repair tests.`);
  else {
    let retained = 0; let merged = 0;
    for (const row of rows) {
      const result = await transaction(db, client => reconcileGithubAccounts(client, vault,
        { userId: row.user_id, workspaceId: row.workspace_id, subject: row.clerk_subject, authenticatedAt: Date.now() }, row.project_id, 'live'));
      retained += result.retained; merged += result.merged;
    }
    console.log(`Retained GitHub identities: ${retained}; duplicate records retired locally: ${merged}. Provider grants unchanged; credentials and identities suppressed.`);
  }
} catch {
  console.error('GitHub reconciliation stopped safely. Values suppressed; inspect reviewed schema/configuration.');
  process.exitCode = 1;
} finally { await db.end(); }
