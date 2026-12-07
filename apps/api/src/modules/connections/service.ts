import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { plans } from '../../../../../packages/config/src/index.ts';
import { identifyGithub } from '../../../../../packages/integrations/src/github.ts';
import { identifyNotion, notionManifest } from '../../../../../packages/integrations/src/notion.ts';
import { identifyLinear } from '../../../../../packages/integrations/src/linear.ts';
import { identifySlack } from '../../../../../packages/integrations/src/slack.ts';
import { identifyCalendar, calendarPermissions } from '../../../../../packages/integrations/src/calendar.ts';
import { identifyGoogle } from '../../../../../packages/integrations/src/google-identity.ts';
import { sheetsPermission } from '../../../../../packages/integrations/src/sheets.ts';
import { identifyGmail, gmailPermissions } from '../../../../../packages/integrations/src/gmail.ts';
import { identifyHubspot } from '../../../../../packages/integrations/src/hubspot.ts';
import { implementedTools } from '../../../../../packages/integrations/src/registry.ts';
import { boundedHttp } from '../../../../../packages/integration-core/src/http.ts';
import { credentialVault, localKeyWrapper, type Envelope } from '../vault/vault.ts';
import type { Config } from '../../../../../packages/config/src/index.ts';
import type { providerOAuthService } from '../oauth/service.ts';
import { providerCredentialSchema } from '../oauth/refresh.ts';

export type FixtureContext = { origin: string; token: string };
const savedCredential = z.strictObject({ token: z.string().min(1).max(16384), installationId: z.number().int().min(0), senderEmail: z.email().max(254).optional() });
export function connectionService(config: Config, db: Database, fixture?: FixtureContext, notionFixture?: FixtureContext, linearFixture?: FixtureContext, slackFixture?: FixtureContext, calendarFixture?: FixtureContext, sheetsFixture?: FixtureContext, gmailFixture?: FixtureContext, hubspotFixture?: FixtureContext, oauth?: ReturnType<typeof providerOAuthService>, suppliedVault?: ReturnType<typeof credentialVault>) {
  const local = config.APP_MODE === 'local';
  if (!local && ([fixture, notionFixture, linearFixture, slackFixture, calendarFixture, sheetsFixture, gmailFixture, hubspotFixture].some(Boolean) || !suppliedVault || !oauth)) throw new Error('Nonlocal connections require a managed vault and OAuth service, never fixtures');
  const source = local ? 'fixture' : 'live';
  const vault = suppliedVault ?? credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, config.APP_MODE, config.LOCAL_VAULT_KEY_ID));
  const fixtures = new Map<string, FixtureContext | undefined>([
    ['github', fixture], ['notion', notionFixture], ['linear', linearFixture], ['slack', slackFixture],
    ['calendar', calendarFixture], ['sheets', sheetsFixture], ['gmail', gmailFixture], ['hubspot', hubspotFixture],
  ]);
  function selectedFixture(toolkit: string) {
    if (!local) throw new AppError('NOT_FOUND', 'Local fixtures are unavailable in this profile.', 404);
    const selected = fixtures.get(toolkit);
    if (!selected) throw new AppError('UNAVAILABLE', 'Local provider fixture unavailable.', 503);
    return selected;
  }
  async function fixtureIdentity(toolkit: string, selected: FixtureContext): Promise<{ reference: string; label: string | null; permissions: string[]; senderEmail?: string; installationId?: number }> {
    const http = boundedHttp({ base: selected.origin, allowedHosts: [], token: selected.token, headers: toolkit === 'notion' ? { 'Notion-Version': notionManifest.apiVersion } : {}, fixture: { mode: 'local', exactOrigin: selected.origin } });
    if (toolkit === 'github') return identifyGithub({ http, requestId: randomUUID(), installationId: 1, permissions: [] });
    if (toolkit === 'notion') return { ...(await identifyNotion(http)), permissions: ['content:read', 'content:insert'] };
    if (toolkit === 'linear') return { ...(await identifyLinear(http)), permissions: ['read', 'issues:create', 'comments:create'] };
    if (toolkit === 'slack') return { ...(await identifySlack(http)), permissions: ['channels:read', 'channels:history', 'chat:write'] };
    if (toolkit === 'calendar') return { ...(await identifyCalendar(http)), permissions: Object.values(calendarPermissions) };
    if (toolkit === 'sheets') return { ...(await identifyGoogle(http)), permissions: [sheetsPermission] };
    if (toolkit === 'gmail') return { ...(await identifyGmail(http)), permissions: Object.values(gmailPermissions) };
    if (toolkit === 'hubspot') return identifyHubspot(http, { clientId: 'fixture-client', clientSecret: 'fixture-secret', accessToken: selected.token });
    throw new AppError('UNAVAILABLE', 'Provider fixture unavailable.', 503);
  }
  const checkGithub = async (principal: Principal, projectId: string, accountId: string, context: () => Promise<import('../../../../../packages/integration-core/src/index.ts').AuthorizedProviderContext>) => {
    await ownedProject(db, principal, projectId);
    const row = (await db.query<{ credential_id: string; version: number; provider_account_ref: string; scopes: string[] }>(
      `SELECT a.credential_id,c.version,a.provider_account_ref,a.scopes FROM connected_accounts a
       JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
       WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.toolkit_slug='github' AND a.source=$5 AND a.status='active'`,
      [accountId, principal.workspaceId, projectId, principal.userId, source],
    )).rows[0];
    if (!row) throw new AppError('NOT_FOUND', 'Active GitHub connection unavailable. Reconnect if authorization expired.', 404);
    try {
      const identity = await identifyGithub(await context());
      if (identity.reference !== row.provider_account_ref || row.scopes.some(scope => !identity.permissions.includes(scope))) throw new AppError('RECONNECT_REQUIRED', 'GitHub identity or permissions changed. Reconnect to review access.', 403);
      // Recheck account state after provider I/O; never report a disconnected
      // account as healthy or update last successful TOOL use for an auth check.
      await transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const active = await client.query("SELECT id FROM connected_accounts WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND owner_user_id=$4 AND status='active' AND credential_id=$5 FOR UPDATE", [accountId, principal.workspaceId, projectId, principal.userId, row.credential_id]);
        if (!active.rowCount) throw new AppError('CONFLICT', 'Connection changed during the check. Reload before retrying.', 409);
        await audit(client, principal, 'connection.check_success', 'connection', accountId);
      });
      return { status: 'active', checkedAt: new Date().toISOString(), notice: 'GitHub identity, installation and saved permissions verified. No repository content was retrieved.' };
    } catch (error) {
      if (error instanceof AppError && ['RECONNECT_REQUIRED', 'PERMISSION_REQUIRED'].includes(error.code)) {
        // Fenced by original credential/version: a concurrent reconnect or
        // successful refresh must never be invalidated by an older request.
        await db.query(`UPDATE connected_accounts a SET status='needs_reauth' FROM credentials c
          WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.status='active'
          AND a.credential_id=$5 AND c.id=a.credential_id AND c.version=$6`, [accountId, principal.workspaceId, projectId, principal.userId, row.credential_id, row.version]);
      }
      throw error;
    }
  };
  return {
    async checkGithub(principal: Principal, projectId: string, accountId: string) {
      return checkGithub(principal, projectId, accountId, () => this.providerContext(principal, projectId, accountId, randomUUID(), 'github'));
    },
    async connectFixture(principal: Principal, projectId: string, label: string, toolkit: 'github' | 'notion' | 'linear' | 'slack' | 'calendar' | 'sheets' | 'gmail' | 'hubspot' = 'github') {
      await ownedProject(db, principal, projectId);
      const selected = selectedFixture(toolkit);
      const identity = await fixtureIdentity(toolkit, selected);
      const credentialId = randomUUID();
      const envelope = await vault.encrypt({ token: selected.token, installationId: toolkit === 'github' ? 1 : 0, ...('senderEmail' in identity ? { senderEmail: identity.senderEmail } : {}) }, { credentialId, workspaceId: principal.workspaceId, projectId, provider: toolkit, schemaVersion: 1 });
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const pro = await client.query("SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now() AND verified_at IS NOT NULL AND state IN ('active','canceled','halted') LIMIT 1", [principal.workspaceId]);
        const limits = plans[pro.rowCount ? 'pro' : 'free'];
        const count = await client.query("SELECT count(*)::int AS count FROM connected_accounts WHERE workspace_id=$1 AND status IN ('active','needs_reauth','error')", [principal.workspaceId]);
        if (count.rows[0].count >= limits.accounts) throw new AppError('LIMIT_EXCEEDED', 'Connected account limit reached. Disconnect an unused account or upgrade.', 429);
        await client.query(
          `INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id,version,schema_version)
           VALUES($1,$2,$3,$11,$4,$5,$6,$7,$8,$9,$10)`,
          [credentialId, principal.workspaceId, projectId, envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, envelope.key_id, envelope.version, envelope.schema_version, toolkit],
        );
        const result = await client.query(
          `INSERT INTO connected_accounts(workspace_id,project_id,owner_user_id,toolkit_slug,provider_account_ref,label,status,scopes,credential_id,source)
           VALUES($1,$2,$3,$8,$4,$5,'active',$6,$7,'fixture') RETURNING id,label,toolkit_slug,status,source,scopes`,
          [principal.workspaceId, projectId, principal.userId, identity.reference, label, JSON.stringify(identity.permissions), credentialId, toolkit],
        );
        await client.query(`INSERT INTO project_defaults(workspace_id,project_id,toolkit_slug,connected_account_id) VALUES($1,$2,$4,$3) ON CONFLICT DO NOTHING`, [principal.workspaceId, projectId, result.rows[0].id, toolkit]);
        for (const tool of implementedTools.filter(tool => tool.toolkit === toolkit)) await client.query(
          `INSERT INTO project_tool_policies(workspace_id,project_id,tool_id,enabled,write_enabled)
           SELECT $1,$2,id,$4,false FROM tools WHERE slug=$3 ON CONFLICT DO NOTHING`, [principal.workspaceId, projectId, tool.slug, tool.risk === 'read'],
        );
        await audit(client, principal, 'connection.fixture_connect', 'connection', result.rows[0].id);
        return result.rows[0];
      });
    },
    async reconnectFixture(principal: Principal, projectId: string, accountId: string) {
      if (!local) throw new AppError('NOT_FOUND', 'Local fixtures are unavailable in this profile.', 404);
      await ownedProject(db, principal, projectId);
      const before = (await db.query<Envelope & { id: string; credential_id: string; toolkit_slug: string; provider_account_ref: string; scopes: string[] }>(
        `SELECT c.*,a.credential_id,a.toolkit_slug,a.provider_account_ref,a.scopes
         FROM connected_accounts a JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
         WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.source='fixture' AND a.status IN ('active','needs_reauth','error')`,
        [accountId, principal.workspaceId, projectId, principal.userId],
      )).rows[0];
      if (!before) throw new AppError('NOT_FOUND', 'Reconnectable connection unavailable.', 404);
      const toolkit = before.toolkit_slug;
      const previous = await vault.decrypt(before, { credentialId: before.id, workspaceId: principal.workspaceId, projectId, provider: toolkit, schemaVersion: 1 });
      if (!savedCredential.safeParse(previous).success) throw new AppError('UNAVAILABLE', 'OAuth reconnection requires a fresh provider consent flow; fixture token replacement is not applicable.', 503);
      const selected = selectedFixture(toolkit);
      const identity = await fixtureIdentity(toolkit, selected);
      if (identity.reference !== before.provider_account_ref) throw new AppError('RECONNECT_REQUIRED', 'Provider account changed. Connect it separately instead of replacing this account.', 403);
      const credentialId = randomUUID();
      const envelope = await vault.encrypt({ token: selected.token, installationId: toolkit === 'github' ? 1 : 0,
        ...('senderEmail' in identity ? { senderEmail: identity.senderEmail } : {}),
      }, { credentialId, workspaceId: principal.workspaceId, projectId, provider: toolkit, schemaVersion: 1 });
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const current = (await client.query(
          `SELECT a.credential_id,c.version,a.status FROM connected_accounts a JOIN credentials c ON c.id=a.credential_id
           AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
           WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.source='fixture' FOR UPDATE OF a,c`,
          [accountId, principal.workspaceId, projectId, principal.userId],
        )).rows[0];
        if (!current || current.credential_id !== before.id || current.version !== before.version || !['active', 'needs_reauth', 'error'].includes(current.status)) {
          throw new AppError('CONFLICT', 'Connection changed during reconnection. Review its current state before retrying.', 409);
        }
        await client.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id,version,schema_version)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,1)`, [credentialId, principal.workspaceId, projectId, toolkit, envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, envelope.key_id]);
        // Never broaden the previous provider grant implicitly. New permissions
        // require a separate reviewed connection/consent path.
        const scopes = before.scopes.filter(scope => identity.permissions.includes(scope));
        await client.query(`UPDATE connected_accounts SET credential_id=$1,status='active',expires_at=NULL,scopes=$2
          WHERE id=$3 AND workspace_id=$4 AND project_id=$5`, [credentialId, JSON.stringify(scopes), accountId, principal.workspaceId, projectId]);
        const selectedDefault = await client.query('SELECT connected_account_id FROM project_defaults WHERE workspace_id=$1 AND project_id=$2 AND toolkit_slug=$3', [principal.workspaceId, projectId, toolkit]);
        if (selectedDefault.rows[0]?.connected_account_id === accountId) await client.query(
          `UPDATE project_tool_policies p SET enabled=false,write_enabled=false,version=p.version+1 FROM tools t
           WHERE t.id=p.tool_id AND p.workspace_id=$1 AND p.project_id=$2 AND t.toolkit_slug=$3 AND t.risk='write'`,
          [principal.workspaceId, projectId, toolkit],
        );
        await client.query('DELETE FROM credentials WHERE id=$1 AND workspace_id=$2 AND project_id=$3', [before.id, principal.workspaceId, projectId]);
        await audit(client, principal, 'connection.fixture_reconnect', 'connection', accountId);
        return { id: accountId, status: 'active', source: 'fixture', notice: 'Local fixture credential replaced. Review selected-account write permissions again.' };
      });
    },
    async setDefault(principal: Principal, projectId: string, accountId: string, expectedToolkit?: string) {
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const account = await client.query("SELECT id,toolkit_slug FROM connected_accounts WHERE workspace_id=$1 AND project_id=$2 AND owner_user_id=$3 AND id=$4 AND status='active' AND source=$5", [principal.workspaceId, projectId, principal.userId, accountId, source]);
        if (!account.rows[0] || (expectedToolkit && account.rows[0].toolkit_slug !== expectedToolkit)) throw new AppError('NOT_FOUND', 'Connection unavailable.', 404);
        await client.query(`INSERT INTO project_defaults(workspace_id,project_id,toolkit_slug,connected_account_id) VALUES($1,$2,$3,$4) ON CONFLICT(project_id,toolkit_slug) DO UPDATE SET connected_account_id=EXCLUDED.connected_account_id`, [principal.workspaceId, projectId, account.rows[0].toolkit_slug, accountId]);
        await client.query(`UPDATE project_tool_policies p SET write_enabled=false,enabled=false,version=p.version+1
          FROM tools t WHERE t.id=p.tool_id AND p.workspace_id=$1 AND p.project_id=$2 AND t.toolkit_slug=$3 AND t.risk='write'`,
          [principal.workspaceId, projectId, account.rows[0].toolkit_slug]);
        await audit(client, principal, 'connection.default', 'connection', accountId);
        return { accountId };
      });
    },
    async disconnect(principal: Principal, projectId: string, accountId: string) {
      const oauthResult = await oauth?.disconnect(principal, projectId, accountId);
      if (oauthResult) return oauthResult;
      if (!local) throw new AppError('NOT_FOUND', 'Connection unavailable.', 404);
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const result = await client.query("UPDATE connected_accounts SET status='revoked' WHERE workspace_id=$1 AND project_id=$2 AND owner_user_id=$3 AND id=$4 RETURNING credential_id,toolkit_slug", [principal.workspaceId, projectId, principal.userId, accountId]);
        if (!result.rows[0]) throw new AppError('NOT_FOUND', 'Connection unavailable.', 404);
        const removedDefault = await client.query('DELETE FROM project_defaults WHERE workspace_id=$1 AND project_id=$2 AND connected_account_id=$3 RETURNING toolkit_slug', [principal.workspaceId, projectId, accountId]);
        if (removedDefault.rowCount) await client.query(
          `UPDATE project_tool_policies p SET enabled=false,write_enabled=false,version=p.version+1
           FROM tools t WHERE t.id=p.tool_id AND p.workspace_id=$1 AND p.project_id=$2 AND t.toolkit_slug=$3 AND t.risk='write'`,
          [principal.workspaceId, projectId, result.rows[0].toolkit_slug],
        );
        await client.query('UPDATE connected_accounts SET credential_id=NULL WHERE workspace_id=$1 AND project_id=$2 AND id=$3', [principal.workspaceId, projectId, accountId]);
        await client.query('DELETE FROM credentials WHERE workspace_id=$1 AND project_id=$2 AND id=$3', [principal.workspaceId, projectId, result.rows[0].credential_id]);
        await audit(client, principal, 'connection.disconnect', 'connection', accountId);
        return { revoked: true, upstreamRevocation: 'not_applicable_local_fixture' };
      });
    },
    async providerContext(principal: Principal, projectId: string, accountId: string, requestId: string, toolkit = 'github') {
      await ownedProject(db, principal, projectId);
      const result = await db.query<Envelope & { id: string; scopes: string[] }>(
        `SELECT c.*,a.scopes FROM connected_accounts a JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
         WHERE a.workspace_id=$1 AND a.project_id=$2 AND a.owner_user_id=$3 AND a.id=$4 AND a.toolkit_slug=$5 AND a.status='active' AND a.source=$6`,
        [principal.workspaceId, projectId, principal.userId, accountId, toolkit, source],
      );
      const row = result.rows[0];
      if (!row) throw new AppError('RECONNECT_REQUIRED', 'Active connection unavailable. Connect or select an account.', 403);
      const plain = await vault.decrypt(row, { credentialId: row.id, workspaceId: principal.workspaceId, projectId, provider: toolkit, schemaVersion: 1 });
      if (providerCredentialSchema.safeParse(plain).success) {
        if (!oauth) throw new AppError('UNAVAILABLE', 'OAuth dispatch is not configured for this profile.', 503);
        return oauth.providerContext(principal, projectId, accountId, requestId, toolkit);
      }
      if (!local) throw new AppError('RECONNECT_REQUIRED', 'Stored authorization is not supported in this profile. Reconnect the account.', 403);
      const credential = savedCredential.parse(plain);
      const selected = selectedFixture(toolkit);
      return { requestId, installationId: credential.installationId, permissions: row.scopes, ...(credential.senderEmail ? { senderEmail: credential.senderEmail } : {}),
        http: boundedHttp({ base: selected.origin, allowedHosts: [], token: credential.token, headers: toolkit === 'notion' ? { 'Notion-Version': notionManifest.apiVersion } : {}, fixture: { mode: 'local', exactOrigin: selected.origin } }),
      };
    },
  };
}
