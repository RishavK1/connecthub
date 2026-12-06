import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import type { OAuthAdapter } from '../../../../../packages/integration-core/src/oauth.ts';
import type { credentialVault, Envelope } from '../vault/vault.ts';
import { providerCredentialSchema } from './refresh.ts';
const reconnectSchema = z.strictObject({ accountId: z.uuid(), credentialId: z.uuid(), version: z.number().int().positive(), reference: z.string().min(1).max(256) });
const secretSchema = z.strictObject({ verifier: z.string().regex(/^[A-Za-z0-9_-]{43}$/), installationId: z.number().int().min(0).max(2147483647), reconnect: reconnectSchema.optional() });
const hash = (state: string) => createHash('sha256').update(state).digest('hex');
export function oauthStateService(db: Database, vault: ReturnType<typeof credentialVault>, apiOrigin: string, mode: 'local' | 'auth-test' | 'live-test' | 'production') {
  return {
    async start(principal: Principal, projectId: string, adapter: OAuthAdapter, installationId: number, reconnectAccountId?: string) {
      if (mode === 'auth-test') throw new AppError('UNAVAILABLE', 'Provider authorization disabled during authentication testing.', 503);
      if ((mode === 'local') !== (adapter.source === 'fixture')) throw new AppError('UNAVAILABLE', 'OAuth adapter/profile mismatch. No authorization started.', 503);
      const minimum = (adapter.installationRequired ?? adapter.provider === 'github') ? 1 : 0;
      if (!Number.isSafeInteger(installationId) || installationId < minimum || installationId > 2147483647) throw new AppError('INVALID_INPUT', 'Select a valid provider installation.');
      const state = randomBytes(32).toString('base64url');
      const verifier = randomBytes(32).toString('base64url');
      const challenge = createHash('sha256').update(verifier).digest('base64url');
      const callbackUri = `${apiOrigin}/v1/oauth/callback/${adapter.provider}`;
      const credentialId = randomUUID();
      const context = { credentialId, workspaceId: principal.workspaceId, projectId, provider: `${adapter.provider}:pkce`, schemaVersion: 1 };
      const authorizationUrl = adapter.authorizationUrl({ state, challenge, callbackUri });
      const parsedUrl = new URL(authorizationUrl);
      if (parsedUrl.protocol !== 'https:' && !(mode === 'local' && parsedUrl.hostname === '127.0.0.1')) throw new AppError('UNAVAILABLE', 'OAuth authorization URL unavailable.', 503);
      await transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        let reconnect: z.infer<typeof reconnectSchema> | undefined;
        if (reconnectAccountId !== undefined) {
          if (!z.uuid().safeParse(reconnectAccountId).success) throw new AppError('INVALID_INPUT', 'Invalid connection.');
          const result = await client.query<Envelope & { id: string; account_id: string; provider_account_ref: string }>(
            `SELECT c.*,a.id AS account_id,a.provider_account_ref FROM connected_accounts a
             JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
             WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.toolkit_slug=$5
             AND a.source=$6 AND a.status IN ('active','needs_reauth','error') FOR UPDATE OF a,c`,
            [reconnectAccountId, principal.workspaceId, projectId, principal.userId, adapter.provider, adapter.source],
          );
          const row = result.rows[0];
          if (!row) throw new AppError('NOT_FOUND', 'Connection unavailable.', 404);
          const old = providerCredentialSchema.safeParse(await vault.decrypt(row, { credentialId: row.id, workspaceId: principal.workspaceId, projectId, provider: adapter.provider, schemaVersion: 1 }));
          if (!old.success) throw new AppError('UNAVAILABLE', 'This account requires its original credential replacement flow.', 503);
          if (old.data.installationId !== installationId) throw new AppError('INVALID_INPUT', 'Reconnect must retain the authorized provider installation.');
          reconnect = { accountId: row.account_id, credentialId: row.id, version: row.version, reference: row.provider_account_ref };
        }
        const envelope = await vault.encrypt({ verifier, installationId, ...(reconnect ? { reconnect } : {}) }, context);
        const outstanding = await client.query('SELECT count(*)::int n FROM oauth_transactions WHERE workspace_id=$1 AND consumed_at IS NULL AND expires_at>now()', [principal.workspaceId]);
        if (outstanding.rows[0].n >= 10) throw new AppError('RATE_LIMITED', 'Too many pending connections. Wait ten minutes before retrying.', 429);
        await client.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id,version,schema_version)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, [credentialId, principal.workspaceId, projectId, context.provider, envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, envelope.key_id, envelope.version, envelope.schema_version]);
        await client.query(`INSERT INTO oauth_transactions(state_hash,workspace_id,project_id,user_id,provider,verifier_credential_id,callback_uri,return_path,expires_at)
          VALUES($1,$2,$3,$4,$5,$6,$7,'/app/connections',now()+interval '10 minutes')`, [hash(state), principal.workspaceId, projectId, principal.userId, adapter.provider, credentialId, callbackUri]);
        await audit(client, principal, 'oauth.start', 'project', projectId);
      });
      return { authorizationUrl, expiresInSeconds: 600 };
    },
    async consume(input: { state: string; provider: string; callbackUri: string; initiatingPrincipal?: Principal }) {
      if (!/^[A-Za-z0-9_-]{43}$/.test(input.state)) throw new AppError('INVALID_INPUT', 'Invalid or expired OAuth state.');
      const record = await transaction(db, async client => {
        const result = await client.query(
          `SELECT o.*,u.clerk_subject,c.ciphertext,c.nonce,c.tag,c.wrapped_dek,c.key_id,c.version,c.schema_version
           FROM oauth_transactions o JOIN credentials c ON c.id=o.verifier_credential_id AND c.workspace_id=o.workspace_id AND c.project_id=o.project_id
           JOIN workspaces w ON w.id=o.workspace_id AND w.owner_user_id=o.user_id JOIN users u ON u.id=o.user_id
           JOIN projects p ON p.id=o.project_id AND p.workspace_id=o.workspace_id
           WHERE o.state_hash=$1 AND o.provider=$2 AND o.callback_uri=$3 AND o.expires_at>now() AND o.consumed_at IS NULL
           AND w.state='active' AND p.state='active' AND u.deleted_at IS NULL FOR UPDATE OF o`,
          [hash(input.state), input.provider, input.callbackUri],
        );
        const row = result.rows[0];
        if (!row || (input.initiatingPrincipal && (input.initiatingPrincipal.userId !== row.user_id || input.initiatingPrincipal.workspaceId !== row.workspace_id))) throw new AppError('INVALID_INPUT', 'Invalid or expired OAuth state.');
        await client.query('UPDATE oauth_transactions SET consumed_at=now(),verifier_credential_id=NULL WHERE state_hash=$1', [hash(input.state)]);
        await client.query('DELETE FROM credentials WHERE id=$1 AND workspace_id=$2 AND project_id=$3', [row.verifier_credential_id, row.workspace_id, row.project_id]);
        return row;
      });
      // Consumed atomically BEFORE decrypt or exchange. Any downstream failure requires a fresh start.
      const secret = secretSchema.parse(await vault.decrypt(record as Envelope, {
        credentialId: record.verifier_credential_id, workspaceId: record.workspace_id, projectId: record.project_id, provider: `${record.provider}:pkce`, schemaVersion: 1,
      }));
      return {
        verifier: secret.verifier, installationId: secret.installationId, projectId: record.project_id as string,
        ...(secret.reconnect ? { reconnect: secret.reconnect } : {}),
        principal: { userId: record.user_id as string, workspaceId: record.workspace_id as string, subject: record.clerk_subject as string, authenticatedAt: 0 },
        returnPath: '/app/connections' as const,
      };
    },
  };
}
