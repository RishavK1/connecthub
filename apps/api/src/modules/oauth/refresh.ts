import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import type { Redis } from 'ioredis';
import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import type { OAuthAdapter, ProviderIdentity } from '../../../../../packages/integration-core/src/oauth.ts';
import type { credentialVault, Envelope } from '../vault/vault.ts';
export const providerCredentialSchema = z.strictObject({
  accessToken: z.string().min(1).max(16384), refreshToken: z.string().min(1).max(16384),
  expiresAt: z.number().int().positive().nullable(), refreshExpiresAt: z.number().int().positive().nullable(),
  installationId: z.number().int().min(0),
  grantedScopes: z.array(z.string().min(1).max(256)).max(100).optional(),
  senderEmail: z.email().max(254).optional(),
  providerReference: z.string().min(1).max(256).optional(),
});
type CredentialRow = Envelope & { id: string; account_id: string; owner_user_id: string; scopes: string[]; provider_account_ref: string };
const releaseLua = "if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) else return 0 end";
export function providerRefreshService(db: Database, redis: Redis, vault: ReturnType<typeof credentialVault>) {
  async function read(principal: Principal, projectId: string, accountId: string, adapter: OAuthAdapter) {
    await ownedProject(db, principal, projectId);
    const result = await db.query<CredentialRow>(
      `SELECT c.*,a.id AS account_id,a.owner_user_id,a.scopes,a.provider_account_ref FROM connected_accounts a JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
       WHERE a.workspace_id=$1 AND a.project_id=$2 AND a.id=$3 AND a.owner_user_id=$4 AND a.toolkit_slug=$5 AND a.status='active' AND a.source=$6`,
      [principal.workspaceId, projectId, accountId, principal.userId, adapter.provider, adapter.source],
    );
    const row = result.rows[0];
    if (!row) throw new AppError('RECONNECT_REQUIRED', 'Connection unavailable or revoked.', 403);
    const context = { credentialId: row.id, workspaceId: principal.workspaceId, projectId, provider: adapter.provider, schemaVersion: 1 };
    const credential = providerCredentialSchema.parse(await vault.decrypt(row, context));
    return { row, context, credential };
  }
  return {
    async current(principal: Principal, projectId: string, accountId: string, adapter: OAuthAdapter, options: { force?: boolean; rejectedAccessToken?: string } = {}) {
      let current = await read(principal, projectId, accountId, adapter);
      const alreadyReplaced = () => options.rejectedAccessToken !== undefined && options.rejectedAccessToken !== current.credential.accessToken;
      if ((!options.force || alreadyReplaced()) && (current.credential.expiresAt === null || current.credential.expiresAt > Date.now() + 60_000)) return current.credential;
      const beforeVersion = current.row.version;
      const lockKey = `refresh:${principal.workspaceId}:${projectId}:${accountId}`;
      const lockOwner = randomBytes(32).toString('base64url');
      if (!(await redis.set(lockKey, lockOwner, 'PX', 60_000, 'NX'))) throw new AppError('CONFLICT', 'Credential refresh already in progress. Retry after the current request finishes.', 409);
      try {
        current = await read(principal, projectId, accountId, adapter);
        if ((!options.force || alreadyReplaced() || current.row.version !== beforeVersion) && (current.credential.expiresAt === null || current.credential.expiresAt > Date.now() + 60_000)) return current.credential;
        let refreshed;
        let identity: ProviderIdentity;
        try {
          refreshed = await adapter.refresh(current.credential);
          // Identity/permission failures after a token rotation must also mark
          // the still-current credential as requiring fresh authorization.
          identity = await adapter.identify(refreshed, current.credential.installationId);
          if (identity.reference !== current.row.provider_account_ref) throw new AppError('RECONNECT_REQUIRED', 'Provider account identity changed. Reconnect.', 403);
          if (current.row.scopes.some(scope => !identity.permissions.includes(scope))) throw new AppError('RECONNECT_REQUIRED', 'Provider permissions changed. Reconnect to review access.', 403);
        }
        catch (error) {
          if (error instanceof AppError && error.code === 'RECONNECT_REQUIRED') {
            await db.query(`UPDATE connected_accounts a SET status='needs_reauth' FROM credentials c
              WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.status='active'
              AND c.id=a.credential_id AND c.version=$4 AND c.id=$5`,
              [accountId, principal.workspaceId, projectId, current.row.version, current.row.id]);
          }
          throw error;
        }
        const credential = providerCredentialSchema.parse({ ...refreshed, installationId: current.credential.installationId,
          ...(identity.senderEmail ? { senderEmail: identity.senderEmail } : {}),
        });
        const envelope = await vault.encrypt(credential, current.context);
        await transaction(db, async client => {
          await ownedProject(client, principal, projectId, true);
          const account = await client.query("SELECT credential_id FROM connected_accounts WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND status='active' FOR UPDATE", [accountId, principal.workspaceId, projectId]);
          if (account.rows[0]?.credential_id !== current.row.id || await redis.get(lockKey) !== lockOwner) throw new AppError('CONFLICT', 'Connection changed while refreshing. Reconnect if needed.', 409);
          const updated = await client.query(
            `UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,key_id=$5,version=version+1
             WHERE id=$6 AND workspace_id=$7 AND project_id=$8 AND version=$9 RETURNING version`,
            [envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, envelope.key_id, current.row.id, principal.workspaceId, projectId, current.row.version],
          );
          if (!updated.rowCount) throw new AppError('CONFLICT', 'Credential changed while refreshing. No stale token was saved.', 409);
          await client.query('UPDATE connected_accounts SET expires_at=$1 WHERE id=$2 AND workspace_id=$3 AND project_id=$4', [credential.expiresAt === null ? null : new Date(credential.expiresAt), accountId, principal.workspaceId, projectId]);
          await audit(client, principal, 'connection.refresh', 'connection', accountId);
        });
        return credential;
      } finally { await redis.eval(releaseLua, 1, lockKey, lockOwner); }
    },
  };
}
