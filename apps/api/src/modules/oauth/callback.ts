import { randomUUID } from 'node:crypto';
import { AppError } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { plans } from '../../../../../packages/config/src/index.ts';
import type { OAuthAdapter } from '../../../../../packages/integration-core/src/oauth.ts';
import { implementedTools } from '../../../../../packages/integrations/src/registry.ts';
import type { credentialVault, Envelope } from '../vault/vault.ts';
import { providerCredentialSchema } from './refresh.ts';
import type { oauthStateService } from './state.ts';
import { InstallationChoiceRequired } from '../../../../../packages/integration-core/src/oauth.ts';
import { reconcileGithubAccounts } from './github-accounts.ts';
export class InstallationChoicePending extends Error {}
export function oauthCallbackService(db: Database, vault: ReturnType<typeof credentialVault>, states: ReturnType<typeof oauthStateService>, apiOrigin: string,
  saveChoices?: (principal: import('../../../../../packages/contracts/src/index.ts').Principal, projectId: string, choices: { id: number; label: string }[]) => Promise<void>) {
  return async (adapter: OAuthAdapter, state: string, code: string, error?: string) => {
     const bound = await states.consume({ state, provider: adapter.provider, callbackUri: `${apiOrigin}/v1/oauth/callback/${adapter.provider}` });
     if (error || !code || code.length > 512) throw new AppError('RECONNECT_REQUIRED', 'Provider authorization denied or callback invalid. Start again.', 403);
    let previous: ReturnType<typeof providerCredentialSchema.parse> | undefined;
    if (bound.reconnect) {
      // Reject stale/revoked targets before exchanging a code. Never infer a
      // reconnect target from the callback query or provider identity alone.
      await ownedProject(db, bound.principal, bound.projectId);
      const row = (await db.query<Envelope & { id: string }>(
        `SELECT c.* FROM connected_accounts a JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
         WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.toolkit_slug=$5 AND a.source=$6
         AND a.status IN ('active','needs_reauth','error') AND c.id=$7 AND c.version=$8 AND a.provider_account_ref=$9`,
        [bound.reconnect.accountId, bound.principal.workspaceId, bound.projectId, bound.principal.userId, adapter.provider, adapter.source,
          bound.reconnect.credentialId, bound.reconnect.version, bound.reconnect.reference],
      )).rows[0];
      if (!row) throw new AppError('CONFLICT', 'Connection changed or was revoked. Start reconnect again.', 409);
      previous = providerCredentialSchema.parse(await vault.decrypt(row, { credentialId: row.id, workspaceId: bound.principal.workspaceId, projectId: bound.projectId, provider: adapter.provider, schemaVersion: 1 }));
    }
    const tokens = await adapter.exchange({ code, verifier: bound.verifier, callbackUri: `${apiOrigin}/v1/oauth/callback/${adapter.provider}` });
    let saved = false;
    try {
      let identity;
      try { identity = await adapter.identify(tokens, bound.installationId); }
      catch (error) {
        if (error instanceof InstallationChoiceRequired && adapter.provider === 'github' && !bound.reconnect && saveChoices) {
          await saveChoices(bound.principal, bound.projectId, error.choices);
          throw new InstallationChoicePending();
        }
        throw error;
      }
      const installationId = adapter.provider === 'github' && bound.installationId === 0 ? identity.installationId : bound.installationId;
      if (adapter.provider === 'github' && (!Number.isSafeInteger(installationId) || !installationId || installationId < 1 || installationId > 2147483647)) throw new AppError('PERMISSION_REQUIRED', 'A verified GitHub App installation is required.', 403);
      const id = randomUUID();
      const credential = providerCredentialSchema.parse({ ...tokens, installationId, ...(identity.senderEmail ? { senderEmail: identity.senderEmail } : {}) });
      const envelope = await vault.encrypt(credential, { credentialId: id, workspaceId: bound.principal.workspaceId, projectId: bound.projectId, provider: adapter.provider, schemaVersion: 1 });
      let reused = false;
      const connection = await transaction(db, async client => {
        await ownedProject(client, bound.principal, bound.projectId, true);
        let target = bound.reconnect;
        if (!target && adapter.provider === 'github') {
          await reconcileGithubAccounts(client, vault, bound.principal, bound.projectId, adapter.source);
          const existing = (await client.query<{ id: string; credential_id: string; version: number; provider_account_ref: string }>(
            `SELECT a.id,a.credential_id,c.version,a.provider_account_ref FROM connected_accounts a
             JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
             WHERE a.workspace_id=$1 AND a.project_id=$2 AND a.owner_user_id=$3 AND a.toolkit_slug='github' AND a.source=$4
             AND a.provider_account_ref=$5 AND a.provider_installation_id=$6 AND a.status IN ('active','needs_reauth','error') FOR UPDATE OF a,c`,
            [bound.principal.workspaceId, bound.projectId, bound.principal.userId, adapter.source, identity.reference, installationId],
          )).rows[0];
          if (existing) {
            target = { accountId: existing.id, credentialId: existing.credential_id, version: existing.version, reference: existing.provider_account_ref };
            const old = (await client.query<Envelope>('SELECT * FROM credentials WHERE id=$1 AND workspace_id=$2 AND project_id=$3', [existing.credential_id, bound.principal.workspaceId, bound.projectId])).rows[0]!;
            previous = providerCredentialSchema.parse(await vault.decrypt(old, { credentialId: existing.credential_id, workspaceId: bound.principal.workspaceId, projectId: bound.projectId, provider: adapter.provider, schemaVersion: 1 }));
            reused = true;
          }
        }
        if (target) {
          const before = (await client.query<{ scopes: string[] }>(
            `SELECT a.scopes FROM connected_accounts a JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
             WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.toolkit_slug=$5 AND a.source=$6
             AND a.status IN ('active','needs_reauth','error') AND c.id=$7 AND c.version=$8 AND a.provider_account_ref=$9 FOR UPDATE OF a,c`,
            [target.accountId, bound.principal.workspaceId, bound.projectId, bound.principal.userId, adapter.provider, adapter.source, target.credentialId, target.version, target.reference],
          )).rows[0];
          if (!before) throw new AppError('CONFLICT', 'Connection changed or was revoked during authorization. No stale credential saved.', 409);
          if (identity.reference !== target.reference) throw new AppError('RECONNECT_REQUIRED', 'Choose the same provider account when reconnecting. The existing connection was not changed.', 403);
          const scopes = before.scopes.filter(scope => identity.permissions.includes(scope));
          if (!scopes.length) throw new AppError('PERMISSION_REQUIRED', 'No previously authorized permission remains. Review provider access before reconnecting.', 403);
          await client.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id,version,schema_version)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,1)`, [id, bound.principal.workspaceId, bound.projectId, adapter.provider, envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, envelope.key_id]);
          const result = await client.query(
            `UPDATE connected_accounts SET credential_id=$1,status='active',scopes=$2,expires_at=$3
             WHERE id=$4 AND workspace_id=$5 AND project_id=$6 RETURNING id,label,status,source`,
            [id, JSON.stringify(scopes), tokens.expiresAt === null ? null : new Date(tokens.expiresAt), target.accountId, bound.principal.workspaceId, bound.projectId],
          );
          await client.query(`UPDATE project_tool_policies p SET write_enabled=false,enabled=false,version=p.version+1
            FROM tools t,project_defaults d WHERE t.id=p.tool_id AND p.workspace_id=$1 AND p.project_id=$2
            AND t.toolkit_slug=$3 AND t.risk='write' AND d.workspace_id=p.workspace_id AND d.project_id=p.project_id
            AND d.toolkit_slug=t.toolkit_slug AND d.connected_account_id=$4`,
            [bound.principal.workspaceId, bound.projectId, adapter.provider, target.accountId]);
          await client.query('DELETE FROM credentials WHERE id=$1 AND workspace_id=$2 AND project_id=$3', [target.credentialId, bound.principal.workspaceId, bound.projectId]);
          await audit(client, bound.principal, 'connection.oauth_reconnect', 'connection', target.accountId);
          return result.rows[0];
        }
        const paid = await client.query("SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now() AND verified_at IS NOT NULL AND state IN ('active','canceled','halted') LIMIT 1", [bound.principal.workspaceId]);
        const count = await client.query("SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1 AND status IN ('active','needs_reauth','error')", [bound.principal.workspaceId]);
        if (count.rows[0].n >= plans[paid.rowCount ? 'pro' : 'free'].accounts) throw new AppError('LIMIT_EXCEEDED', 'Connected account cap reached. Disconnect an unused account before retrying.', 429);
        await client.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id,version,schema_version)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,1)`, [id, bound.principal.workspaceId, bound.projectId, adapter.provider, envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, envelope.key_id]);
        const result = await client.query(
          `INSERT INTO connected_accounts(workspace_id,project_id,owner_user_id,toolkit_slug,provider_account_ref,label,status,scopes,expires_at,credential_id,source)
           VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10) RETURNING id,label,status,source`,
           [bound.principal.workspaceId, bound.projectId, bound.principal.userId, adapter.provider, identity.reference, identity.label, JSON.stringify(identity.permissions), tokens.expiresAt === null ? null : new Date(tokens.expiresAt), id, adapter.source],
        );
        await client.query('INSERT INTO project_defaults(workspace_id,project_id,toolkit_slug,connected_account_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING', [bound.principal.workspaceId, bound.projectId, adapter.provider, result.rows[0].id]);
        for (const tool of implementedTools.filter(tool => tool.toolkit === adapter.provider)) {
          await client.query(`INSERT INTO project_tool_policies(workspace_id,project_id,tool_id,enabled,write_enabled)
            SELECT $1,$2,id,$4,false FROM tools WHERE slug=$3 ON CONFLICT DO NOTHING`, [bound.principal.workspaceId, bound.projectId, tool.slug, tool.risk === 'read' && tool.requiredPermissions.every(permission => identity.permissions.includes(permission))]);
        }
        if (adapter.provider === 'github') await client.query('UPDATE connected_accounts SET provider_installation_id=$1 WHERE id=$2 AND workspace_id=$3 AND project_id=$4', [installationId, result.rows[0].id, bound.principal.workspaceId, bound.projectId]);
        await audit(client, bound.principal, 'connection.oauth_complete', 'connection', result.rows[0].id);
        return result.rows[0];
      });
      saved = true;
      if (previous && previous.accessToken !== tokens.accessToken) {
        if (adapter.revocationScope === 'token') {
          try {
            if (await adapter.revoke(previous) !== 'revoked') await audit(db, bound.principal, 'oauth.previous_token_cleanup_unconfirmed', 'connection', connection.id);
          } catch { await audit(db, bound.principal, 'oauth.previous_token_cleanup_unconfirmed', 'connection', connection.id); }
        } else await audit(db, bound.principal, 'oauth.previous_grant_cleanup_requires_review', 'connection', connection.id);
      }
      return { connection, returnPath: bound.returnPath, outcome: bound.reconnect || reused ? 'reconnected' : 'connected' };
    } finally {
      if (!saved) {
        // Revoking a Google project-level grant can break other connections.
        // Automatic rollback cleanup is allowed only for explicitly token-local
        // revocation. Broader revocation requires a separate owner decision.
        if (adapter.revocationScope !== 'token' || previous?.accessToken === tokens.accessToken) {
          await audit(db, bound.principal, 'oauth.failed_exchange_cleanup_requires_review', 'project', bound.projectId);
        } else {
          try {
            if (await adapter.revoke(tokens) !== 'revoked') {
              await audit(db, bound.principal, 'oauth.failed_exchange_cleanup_unconfirmed', 'project', bound.projectId);
            }
          }
          catch { /* No fake upstream success. Record a sanitized failed cleanup event only. */
            await audit(db, bound.principal, 'oauth.failed_exchange_cleanup_unconfirmed', 'project', bound.projectId);
          }
        }
      }
    }
  };
}
