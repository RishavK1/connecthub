import type { PoolClient } from 'pg';
import { audit, ownedProject } from '../../../../../packages/database/src/index.ts';
import type { Principal } from '../../../../../packages/contracts/src/index.ts';
import type { credentialVault, Envelope } from '../vault/vault.ts';
import { providerCredentialSchema } from './refresh.ts';

// Run under the project lock in the caller's transaction. Legacy credentials
// carry the installation inside authenticated ciphertext; labels are not identity.
export async function reconcileGithubAccounts(db: PoolClient, vault: ReturnType<typeof credentialVault>, principal: Principal, projectId: string, source: 'live' | 'fixture') {
  await ownedProject(db, principal, projectId, true);
  const rows = (await db.query<Envelope & { id: string; account_id: string; provider_account_ref: string }>(
    `SELECT c.*,a.id AS account_id,a.provider_account_ref FROM connected_accounts a
     JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
     LEFT JOIN project_defaults d ON d.workspace_id=a.workspace_id AND d.project_id=a.project_id AND d.connected_account_id=a.id
     WHERE a.workspace_id=$1 AND a.project_id=$2 AND a.owner_user_id=$3 AND a.toolkit_slug='github' AND a.source=$4
     AND a.status IN ('active','needs_reauth','error')
     ORDER BY (d.connected_account_id IS NOT NULL) DESC,a.last_used_at DESC NULLS LAST,a.created_at,a.id LIMIT 101 FOR UPDATE OF a,c`,
    [principal.workspaceId, projectId, principal.userId, source],
  )).rows;
  if (rows.length > 100) throw new Error('GitHub connection repair exceeds bounded batch');
  const groups = new Map<string, { accountId: string; installationId: number }>();
  let merged = 0;
  for (const row of rows) {
    const parsed = providerCredentialSchema.safeParse(await vault.decrypt(row, { credentialId: row.id, workspaceId: principal.workspaceId, projectId, provider: 'github', schemaVersion: 1 }));
    if (!parsed.success) continue; // Static local fixtures are a different credential type.
    const installationId = parsed.data.installationId;
    if (!Number.isSafeInteger(installationId) || installationId < 1) throw new Error('Invalid saved GitHub installation');
    const key = JSON.stringify([row.provider_account_ref, installationId]);
    const primary = groups.get(key);
    if (!primary) { groups.set(key, { accountId: row.account_id, installationId }); continue; }
    await db.query("UPDATE connected_accounts SET status='revoked',credential_id=NULL WHERE id=$1 AND workspace_id=$2 AND project_id=$3", [row.account_id, principal.workspaceId, projectId]);
    // Retain audit/history rows. Do not revoke upstream: a duplicate may share
    // the very same provider token as the retained connection.
    await db.query('DELETE FROM credentials c WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND NOT EXISTS(SELECT 1 FROM connected_accounts a WHERE a.credential_id=c.id)', [row.id, principal.workspaceId, projectId]);
    await audit(db, principal, 'connection.duplicate_retired', 'connection', row.account_id);
    merged++;
  }
  for (const primary of groups.values()) await db.query('UPDATE connected_accounts SET provider_installation_id=$1 WHERE id=$2 AND workspace_id=$3 AND project_id=$4', [primary.installationId, primary.accountId, principal.workspaceId, projectId]);
  return { retained: groups.size, merged };
}
