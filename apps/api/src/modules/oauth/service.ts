import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import type { Redis } from 'ioredis';
import type { OAuthAdapter } from '../../../../../packages/integration-core/src/oauth.ts';
import type { AuthorizedProviderContext, ProviderHttp } from '../../../../../packages/integration-core/src/index.ts';
import { implementedTools } from '../../../../../packages/integrations/src/registry.ts';
import type { credentialVault, Envelope } from '../vault/vault.ts';
import { oauthStateService } from './state.ts';
import { oauthCallbackService, InstallationChoicePending } from './callback.ts';
import { providerCredentialSchema, providerRefreshService } from './refresh.ts';
import { z } from 'zod';

// Trusted server composition only, never accepted in HTTP input or tool args.
// Live factories must supply fixed provider HTTP origins. Fixtures are explicit,
// separately injected and must never be used in a nonlocal profile.
export type OAuthBinding = {
  adapter: OAuthAdapter;
  providerHttp: (accessToken: string, deadline: number) => ProviderHttp;
};
export function providerOAuthService(db: Database, redis: Redis, vault: ReturnType<typeof credentialVault>,
  options: { apiOrigin: string; mode: 'local' | 'auth-test' | 'live-test' | 'production'; bindings: readonly OAuthBinding[] }) {
  const bindings = new Map<string, OAuthBinding>();
  if (options.mode === 'auth-test' && options.bindings.length) throw new Error('Provider OAuth disabled during authentication testing');
  for (const binding of options.bindings) {
    const { adapter } = binding;
    if ((options.mode === 'local') !== (adapter.source === 'fixture') || bindings.has(adapter.provider) || !implementedTools.some(tool => tool.toolkit === adapter.provider)) throw new Error('Invalid or profile-mismatched OAuth binding');
    bindings.set(adapter.provider, binding);
  }
  const states = oauthStateService(db, vault, options.apiOrigin, options.mode);
  const choiceKey = (principal: Principal, projectId: string) => `github:choices:${principal.workspaceId}:${principal.userId}:${projectId}`;
  const choiceSchema = z.array(z.strictObject({ id: z.number().int().positive().max(2147483647), label: z.string().min(1).max(100) })).max(100);
  const callback = oauthCallbackService(db, vault, states, options.apiOrigin, async (principal, projectId, choices) => {
    await redis.set(choiceKey(principal, projectId), JSON.stringify(choiceSchema.parse(choices)), 'EX', 600);
  });
  const refresh = providerRefreshService(db, redis, vault);
  const bindingFor = (provider: string) => {
    const binding = bindings.get(provider);
    if (!binding) throw new AppError('UNAVAILABLE', 'Provider OAuth is not configured and verified for this profile. No authorization or provider request was started.', 503);
    return binding;
  };
  return {
    async start(principal: Principal, projectId: string, provider: string, installationId: number, reconnectAccountId?: string) {
      await ownedProject(db, principal, projectId);
      return states.start(principal, projectId, bindingFor(provider).adapter, installationId, reconnectAccountId);
    },
    async complete(provider: string, input: { state: string; code?: string | undefined; error?: string | undefined }) {
      try { return await callback(bindingFor(provider).adapter, input.state, input.code ?? '', input.error); }
      catch (error) { if (error instanceof InstallationChoicePending) return { outcome: 'choose_installation' as const }; throw error; }
    },
    async installationChoices(principal: Principal, projectId: string) {
      await ownedProject(db, principal, projectId);
      const raw = await redis.get(choiceKey(principal, projectId));
      return { items: raw ? choiceSchema.parse(JSON.parse(raw)) : [], pending: raw !== null };
    },
    async selectInstallation(principal: Principal, projectId: string, installationId: number) {
      await ownedProject(db, principal, projectId);
      const raw = await redis.get(choiceKey(principal, projectId));
      if (!raw || !choiceSchema.parse(JSON.parse(raw)).some(item => item.id === installationId)) throw new AppError('INVALID_INPUT', 'Account selection expired. Connect GitHub again.');
      const started = await states.start(principal, projectId, bindingFor('github').adapter, installationId);
      await redis.del(choiceKey(principal, projectId));
      return started;
    },
    async providerContext(principal: Principal, projectId: string, accountId: string, requestId: string, provider: string): Promise<AuthorizedProviderContext> {
      await ownedProject(db, principal, projectId);
      const binding = bindingFor(provider);
      const deadline = Date.now() + 15000;
      const credential = await refresh.current(principal, projectId, accountId, binding.adapter);
      const row = (await db.query<{ scopes: string[] }>(`SELECT scopes FROM connected_accounts
        WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND owner_user_id=$4 AND toolkit_slug=$5 AND source=$6 AND status='active'`,
        [accountId, principal.workspaceId, projectId, principal.userId, provider, binding.adapter.source])).rows[0];
      if (!row) throw new AppError('RECONNECT_REQUIRED', 'Connection changed or was revoked.', 403);
      const markRejected = async (token: string) => {
        const saved = (await db.query<Envelope & { id: string }>(`SELECT c.* FROM connected_accounts a
          JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
          WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.toolkit_slug=$5 AND a.source=$6 AND a.status='active'`,
          [accountId, principal.workspaceId, projectId, principal.userId, provider, binding.adapter.source])).rows[0];
        if (!saved) return;
        const value = providerCredentialSchema.parse(await vault.decrypt(saved, { credentialId: saved.id, workspaceId: principal.workspaceId, projectId, provider, schemaVersion: 1 }));
        if (value.accessToken !== token) return; // A newer refresh/reconnect wins.
        await db.query(`UPDATE connected_accounts a SET status='needs_reauth' FROM credentials c
          WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.status='active'
          AND a.credential_id=$5 AND c.id=a.credential_id AND c.version=$6 AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id`,
          [accountId, principal.workspaceId, projectId, principal.userId, saved.id, saved.version]);
      };
      return { requestId, installationId: credential.installationId, permissions: row.scopes,
        ...(credential.senderEmail ? { senderEmail: credential.senderEmail } : {}),
        http: { async request(input) {
          if (Date.now() >= deadline) throw new AppError('PROVIDER_ERROR', 'Provider deadline exceeded.', 502);
          const request = async (token: string) => {
            const result = await binding.providerHttp(token, deadline).request(input);
            // Slack reports expired credentials in a200 envelope, not a401.
            const data = result.data;
            if (provider === 'slack' && data && typeof data === 'object' && 'ok' in data && data.ok === false &&
                'error' in data && typeof data.error === 'string' && ['invalid_auth', 'token_expired', 'token_revoked', 'account_inactive'].includes(data.error)) {
              throw new AppError('RECONNECT_REQUIRED', 'Slack authorization expired or revoked.', 403);
            }
            return result;
          };
          try { return await request(credential.accessToken); }
          catch (error) {
            // Explicitly safe reads only, once. A write401 is never replayed.
            if (!(error instanceof AppError) || error.code !== 'RECONNECT_REQUIRED') throw error;
            if (!input.safeRead || Date.now() >= deadline) { await markRejected(credential.accessToken); throw error; }
            const replacement = await refresh.current(principal, projectId, accountId, binding.adapter,
              { force: true, rejectedAccessToken: credential.accessToken });
            if (Date.now() >= deadline) throw new AppError('PROVIDER_ERROR', 'Provider deadline exceeded after refresh.', 502);
            try { return await request(replacement.accessToken); }
            catch (retryError) {
              if (retryError instanceof AppError && retryError.code === 'RECONNECT_REQUIRED') await markRejected(replacement.accessToken);
              throw retryError;
            }
          }
        } },
      };
    },
    async reconnect(principal: Principal, projectId: string, accountId: string) {
      await ownedProject(db, principal, projectId);
      const row = (await db.query<Envelope & { id: string; toolkit_slug: string }>(
        `SELECT c.*,a.toolkit_slug FROM connected_accounts a JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
         WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.status IN ('active','needs_reauth','error')`,
        [accountId, principal.workspaceId, projectId, principal.userId],
      )).rows[0];
      if (!row) throw new AppError('NOT_FOUND', 'Connection unavailable.', 404);
      const credential = providerCredentialSchema.safeParse(await vault.decrypt(row, { credentialId: row.id, workspaceId: principal.workspaceId, projectId, provider: row.toolkit_slug, schemaVersion: 1 }));
      if (!credential.success) throw new AppError('UNAVAILABLE', 'Use this account’s original fixture or API-key replacement flow.', 503);
      return states.start(principal, projectId, bindingFor(row.toolkit_slug).adapter, credential.data.installationId, accountId);
    },
    async disconnect(principal: Principal, projectId: string, accountId: string) {
      // Disable access and remove credentials in a committed transaction before
      // any upstream call. A provider outage must never keep local access alive.
      const removed = await transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const row = (await client.query<Envelope & { id: string; toolkit_slug: string; source: string }>(
          `SELECT c.*,a.toolkit_slug,a.source FROM connected_accounts a
           JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
           WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.source=$5 FOR UPDATE OF a,c`,
          [accountId, principal.workspaceId, projectId, principal.userId, options.mode === 'local' ? 'fixture' : 'live'],
        )).rows[0];
        if (!row) {
          const account = (await client.query<{ status: string }>('SELECT status FROM connected_accounts WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND owner_user_id=$4', [accountId, principal.workspaceId, projectId, principal.userId])).rows[0];
          return account?.status === 'revoked' ? { alreadyRevoked: true as const } : undefined;
        }
        const credential = providerCredentialSchema.safeParse(await vault.decrypt(row, { credentialId: row.id, workspaceId: principal.workspaceId, projectId, provider: row.toolkit_slug, schemaVersion: 1 }));
        if (!credential.success) return undefined; // Existing static-fixture path.
        await client.query("UPDATE connected_accounts SET status='revoked',credential_id=NULL WHERE id=$1 AND workspace_id=$2 AND project_id=$3", [accountId, principal.workspaceId, projectId]);
        const selected = await client.query('DELETE FROM project_defaults WHERE workspace_id=$1 AND project_id=$2 AND connected_account_id=$3 RETURNING toolkit_slug', [principal.workspaceId, projectId, accountId]);
        if (selected.rowCount) await client.query(`UPDATE project_tool_policies p SET enabled=false,write_enabled=false,version=p.version+1
          FROM tools t WHERE t.id=p.tool_id AND p.workspace_id=$1 AND p.project_id=$2 AND t.toolkit_slug=$3 AND t.risk='write'`, [principal.workspaceId, projectId, row.toolkit_slug]);
        await client.query('DELETE FROM credentials WHERE id=$1 AND workspace_id=$2 AND project_id=$3', [row.id, principal.workspaceId, projectId]);
        await audit(client, principal, 'connection.disconnect', 'connection', accountId);
        return { credential: credential.data, provider: row.toolkit_slug, source: row.source };
      });
      if (!removed) return undefined;
      if ('alreadyRevoked' in removed) return { revoked: true, upstreamRevocation: 'not_retried',
        notice: 'Local access was already revoked. No upstream operation was repeated; review provider authorization settings if needed.' };
      const binding = bindings.get(removed.provider);
      let upstreamRevocation = 'unsupported_or_unconfigured';
      if (binding?.adapter.source === removed.source && binding.adapter.revocationScope === 'token') {
        try { upstreamRevocation = await binding.adapter.revoke(removed.credential); }
        catch { upstreamRevocation = 'unconfirmed'; }
      } else if (binding?.adapter.revocationScope === 'grant') upstreamRevocation = 'requires_provider_review';
      await audit(db, principal, `connection.upstream_revoke_${upstreamRevocation}`, 'connection', accountId);
      return { revoked: true, upstreamRevocation,
        notice: upstreamRevocation === 'revoked' ? 'Local access disabled and token revocation confirmed.' : 'Local access disabled and credential deleted. Upstream authorization may remain. Review the provider’s app authorization settings; shared grants are not automatically revoked.' };
    },
  };
}
