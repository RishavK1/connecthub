import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { transaction } from '../../packages/database/src/index.ts';
import { reconcileGithubAccounts } from '../../apps/api/src/modules/oauth/github-accounts.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { credentialVault, localKeyWrapper } from '../../apps/api/src/modules/vault/vault.ts';
import { oauthStateService } from '../../apps/api/src/modules/oauth/state.ts';
import { oauthCallbackService } from '../../apps/api/src/modules/oauth/callback.ts';
import { providerRefreshService } from '../../apps/api/src/modules/oauth/refresh.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { githubOAuthAdapter } from '../../packages/integrations/src/github-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import type { OAuthAdapter } from '../../packages/integration-core/src/oauth.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { invocationService } from '../../apps/api/src/modules/usage/admission.ts';
import { AppError } from '../../packages/contracts/src/index.ts';

const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
async function harness() {
  const app = await createApplication(config);
  const origin = 'https://api.example.test';
  const callbackUri = `${origin}/v1/oauth/callback/github`;
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const http = (token: string, basic = false) => boundedHttp({ base: app.fixture.origin, allowedHosts: [], token: basic ? '' : token,
    fixture: { mode: 'local', exactOrigin: app.fixture.origin },
    headers: basic ? { Authorization: `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}` } : {} });
  const adapter: OAuthAdapter = { ...githubOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri,
    boundary: { tokenHttp: http(''), apiHttp: http } }), source: 'fixture' };
  const owner = await provision(app.db, `test:oauth-reconnect:${randomUUID()}`, 'OAuth reconnect');
  const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id as string;
  const states = oauthStateService(app.db, vault, origin, 'local');
  const callback = oauthCallbackService(app.db, vault, states, origin);
  const pending = async (accountId?: string) => {
    const url = new URL((await states.start(owner, project, adapter, 1, accountId)).authorizationUrl);
    assert.equal(url.searchParams.get('prompt'), 'select_account');
    return { state: url.searchParams.get('state')!, code: app.fixture.issueCode(url.searchParams.get('code_challenge')!, callbackUri) };
  };
  const initial = await pending();
  const account = (await callback(adapter, initial.state, initial.code)).connection;
  return { app, owner, project, states, callback, pending, adapter, account, vault };
}
test('OAuth reconnect at cap preserves account/label/default, replaces and deletes credential, intersects scopes and resets selected writes', async () => {
  const h = await harness();
  const { app, owner, project, account, adapter } = h;
  try {
    const connections = connectionService(config, app.db, app.fixture);
    for (let i = 0; i < 4; i++) await connections.connectFixture(owner, project, `Cap fixture ${i}`);
    await app.db.query("UPDATE connected_accounts SET label='Retain my label',scopes='[\"metadata:read\",\"issues:read\"]',status='needs_reauth' WHERE id=$1", [account.id]);
    await app.db.query(`UPDATE project_tool_policies p SET enabled=true,write_enabled=true FROM tools t
      WHERE p.tool_id=t.id AND p.workspace_id=$1 AND p.project_id=$2 AND t.toolkit_slug='github' AND t.risk='write'`, [owner.workspaceId, project]);
    const before = (await app.db.query('SELECT credential_id FROM connected_accounts WHERE id=$1', [account.id])).rows[0].credential_id;
    const oldTokens = await app.db.query('SELECT * FROM credentials WHERE id=$1', [before]);
    const old = await h.vault.decrypt(oldTokens.rows[0], { credentialId: before, workspaceId: owner.workspaceId, projectId: project, provider: 'github', schemaVersion: 1 }) as { accessToken: string };
    const pending = await h.pending(account.id);
    const result = await h.callback(adapter, pending.state, pending.code);
    assert.equal(result.outcome, 'reconnected');
    assert.equal(result.connection.id, account.id);
    assert.equal(result.connection.label, 'Retain my label');
    const after = (await app.db.query('SELECT * FROM connected_accounts WHERE id=$1', [account.id])).rows[0];
    assert.notEqual(after.credential_id, before);
    assert.deepEqual(after.scopes, ['metadata:read', 'issues:read']);
    assert.equal((await app.db.query('SELECT id FROM credentials WHERE id=$1', [before])).rowCount, 0);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 5);
    assert.equal((await app.db.query('SELECT connected_account_id FROM project_defaults WHERE project_id=$1 AND toolkit_slug=$2', [project, 'github'])).rows[0].connected_account_id, account.id);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM project_tool_policies WHERE workspace_id=$1 AND write_enabled', [owner.workspaceId])).rows[0].n, 0);
    await assert.rejects(() => adapter.identify({ accessToken: old.accessToken, refreshToken: 'unused', expiresAt: null, refreshExpiresAt: null }, 1), { code: 'RECONNECT_REQUIRED' });
    await assert.rejects(() => h.callback(adapter, pending.state, pending.code), { code: 'INVALID_INPUT' });
  } finally { await app.close(); }
});
test('OAuth reconnect denies foreign/revoked/static targets before provider I/O, preserves nonselected write consent', async () => {
  const h = await harness();
  const { app, owner, project, adapter } = h;
  try {
    const other = await provision(app.db, `test:oauth-foreign:${randomUUID()}`, 'Other');
    const calls = app.fixture.calls.length;
    await assert.rejects(() => h.states.start(other, project, adapter, 1, h.account.id), { code: 'NOT_FOUND' });
    await assert.rejects(() => h.states.start(owner, project, adapter, 2, h.account.id), { code: 'INVALID_INPUT' });
    assert.equal(app.fixture.calls.length, calls);
    const connections = connectionService(config, app.db, app.fixture);
    const selected = await connections.connectFixture(owner, project, 'Selected static fixture');
    await connections.setDefault(owner, project, selected.id, 'github');
    await app.db.query(`UPDATE project_tool_policies p SET enabled=true,write_enabled=true FROM tools t
      WHERE p.tool_id=t.id AND p.workspace_id=$1 AND t.toolkit_slug='github' AND t.risk='write'`, [owner.workspaceId]);
    await assert.rejects(() => h.states.start(owner, project, adapter, 1, selected.id), { code: 'UNAVAILABLE' });
    const pending = await h.pending(h.account.id);
    await h.callback(adapter, pending.state, pending.code);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM project_tool_policies WHERE workspace_id=$1 AND write_enabled', [owner.workspaceId])).rows[0].n, 2);
    await connections.disconnect(owner, project, h.account.id);
    await assert.rejects(() => h.pending(h.account.id), { code: 'NOT_FOUND' });
  } finally { await app.close(); }
});
for (const scenario of ['identity_changed', 'provider_failure', 'stale_second_flow', 'disconnect_during_callback'] as const) test(`OAuth reconnect recovery: ${scenario} never overwrites or resurrects current account`, async () => {
  const h = await harness();
  const { app, owner, project, adapter, account } = h;
  let release: (() => void) | undefined;
  try {
    const before = (await app.db.query('SELECT credential_id FROM connected_accounts WHERE id=$1', [account.id])).rows[0].credential_id;
    const pending = await h.pending(account.id);
    if (scenario === 'identity_changed') {
      const wrong = { ...adapter, identify: async () => ({ reference: 'different-owner', label: 'Wrong', permissions: ['metadata:read'] }) };
      await assert.rejects(() => h.callback(wrong, pending.state, pending.code), { code: 'RECONNECT_REQUIRED' });
    } else if (scenario === 'provider_failure') {
      app.fixture.setFailure(503);
      await assert.rejects(() => h.callback(adapter, pending.state, pending.code), { code: 'PROVIDER_ERROR' });
      app.fixture.setFailure(0);
    } else if (scenario === 'stale_second_flow') {
      const stale = await h.pending(account.id);
      await h.callback(adapter, pending.state, pending.code);
      const count = app.fixture.calls.length;
      await assert.rejects(() => h.callback(adapter, stale.state, stale.code), { code: 'CONFLICT' });
      assert.equal(app.fixture.calls.length, count);
    } else {
      let entered!: () => void;
      const ready = new Promise<void>(resolve => { entered = resolve; });
      const gate = new Promise<void>(resolve => { release = resolve; });
      const delayed = { ...adapter, identify: async (...args: Parameters<OAuthAdapter['identify']>) => {
        const identity = await adapter.identify(...args); entered(); await gate; return identity;
      } };
      const response = h.callback(delayed, pending.state, pending.code);
      await ready;
      await connectionService(config, app.db, app.fixture).disconnect(owner, project, account.id);
      release!();
      await assert.rejects(() => response, { code: 'CONFLICT' });
    }
    const row = (await app.db.query('SELECT credential_id,status FROM connected_accounts WHERE id=$1', [account.id])).rows[0];
    assert.equal(row.status, scenario === 'disconnect_during_callback' ? 'revoked' : 'active');
    assert.equal(row.credential_id === before, !['stale_second_flow', 'disconnect_during_callback'].includes(scenario));
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, scenario === 'disconnect_during_callback' ? 0 : 1);
    if (scenario !== 'disconnect_during_callback') assert.ok((await providerRefreshService(app.db, app.redis, h.vault).current(owner, project, account.id, adapter)).accessToken);
  } finally { release?.(); await app.close(); }
});

for (const replacement of ['reconnect', 'refresh_version'] as const) test(`late authentication failure cannot mark a replacement credential needs_reauth: ${replacement}`, async () => {
  const h = await harness();
  const { app, owner, project, account } = h;
  let release!: () => void;
  let entered!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const ready = new Promise<void>(resolve => { entered = resolve; });
  try {
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Late failure', allowWrite: false, expiresInDays: 1 });
    const connections = connectionService(config, app.db, app.fixture);
    const invocations = invocationService(app.db, app.redis, { ...connections, providerContext: async () => {
      entered(); await gate; throw new AppError('RECONNECT_REQUIRED', 'Old provider token rejected.', 403);
    } });
    const pending = invocations.invoke(await keys.authenticate(key.key), 'github_list_repositories', {});
    await ready;
    if (replacement === 'reconnect') {
      const reconnect = await h.pending(account.id);
      await h.callback(h.adapter, reconnect.state, reconnect.code);
    } else await providerRefreshService(app.db, app.redis, h.vault).current(owner, project, account.id, h.adapter, { force: true });
    release();
    await assert.rejects(() => pending, { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'active');
  } finally { release(); await app.close(); }
});

test('repeated and concurrent GitHub Connect callbacks reuse the same user/installation without consuming extra accounts', async () => {
  const h = await harness();
  try {
    const before = (await h.app.db.query('SELECT credential_id FROM connected_accounts WHERE id=$1', [h.account.id])).rows[0].credential_id;
    const first = await h.pending();
    const second = await h.pending();
    const results = await Promise.all([h.callback(h.adapter, first.state, first.code), h.callback(h.adapter, second.state, second.code)]);
    assert.ok(results.every(result => result.connection.id === h.account.id && result.outcome === 'reconnected'));
    assert.equal((await h.app.db.query("SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1 AND status='active'", [h.owner.workspaceId])).rows[0].n, 1);
    assert.equal((await h.app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [h.owner.workspaceId])).rows[0].n, 1);
    assert.equal((await h.app.db.query('SELECT id FROM credentials WHERE id=$1', [before])).rowCount, 0);
    assert.equal((await h.app.db.query('SELECT connected_account_id FROM project_defaults WHERE project_id=$1', [h.project])).rows[0].connected_account_id, h.account.id);
    assert.equal((await h.app.db.query('SELECT provider_installation_id FROM connected_accounts WHERE id=$1', [h.account.id])).rows[0].provider_installation_id, 1);
    const next = await h.pending();
    const anotherInstallation = { ...h.adapter, identify: async () => ({ reference: '1', label: 'Fixture organization', permissions: ['metadata:read', 'issues:read'], installationId: 2 }) };
    // The fixture user ID comes from the adapter, never the account's label.
    const sameRef = (await h.app.db.query('SELECT provider_account_ref FROM connected_accounts WHERE id=$1', [h.account.id])).rows[0].provider_account_ref;
    anotherInstallation.identify = async () => ({ reference: sameRef, label: 'Fixture organization', permissions: ['metadata:read', 'issues:read'], installationId: 2 });
    const start = new URL((await h.states.start(h.owner, h.project, anotherInstallation, 0)).authorizationUrl);
    const code = h.app.fixture.issueCode(start.searchParams.get('code_challenge')!, 'https://api.example.test/v1/oauth/callback/github');
    const other = await h.callback(anotherInstallation, start.searchParams.get('state')!, code);
    assert.notEqual(other.connection.id, h.account.id);
    assert.equal((await h.app.db.query("SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1 AND status='active'", [h.owner.workspaceId])).rows[0].n, 2);
    // Consume the unused pending state without persisting a third account.
    await h.callback(h.adapter, next.state, next.code);
    assert.equal((await h.app.db.query("SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1 AND status='active'", [h.owner.workspaceId])).rows[0].n, 2);
  } finally { await h.app.close(); }
});

test('legacy GitHub duplicate repair retains selected connection and token, retires duplicate locally, enforces identity constraint and denies foreign owner', async () => {
  const h = await harness();
  try {
    const account = (await h.app.db.query('SELECT * FROM connected_accounts WHERE id=$1', [h.account.id])).rows[0];
    const old = (await h.app.db.query('SELECT * FROM credentials WHERE id=$1', [account.credential_id])).rows[0];
    const tokens = await h.vault.decrypt(old, { credentialId: old.id, workspaceId: h.owner.workspaceId, projectId: h.project, provider: 'github', schemaVersion: 1 });
    const id = randomUUID();
    const envelope = await h.vault.encrypt(tokens, { credentialId: id, workspaceId: h.owner.workspaceId, projectId: h.project, provider: 'github', schemaVersion: 1 });
    await h.app.db.query('UPDATE connected_accounts SET provider_installation_id=NULL WHERE id=$1', [account.id]);
    await h.app.db.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id,version,schema_version)
      VALUES($1,$2,$3,'github',$4,$5,$6,$7,$8,1,1)`, [id,h.owner.workspaceId,h.project,envelope.ciphertext,envelope.nonce,envelope.tag,envelope.wrapped_dek,envelope.key_id]);
    const duplicate = (await h.app.db.query(`INSERT INTO connected_accounts(workspace_id,project_id,owner_user_id,toolkit_slug,provider_account_ref,label,status,scopes,credential_id,source)
      VALUES($1,$2,$3,'github',$4,'Duplicate label','active',$5,$6,'fixture') RETURNING id`, [h.owner.workspaceId,h.project,h.owner.userId,account.provider_account_ref,JSON.stringify(account.scopes),id])).rows[0];
    const other = await provision(h.app.db, `test:duplicate-other:${randomUUID()}`, 'Other');
    await assert.rejects(() => transaction(h.app.db, client => reconcileGithubAccounts(client,h.vault,other,h.project,'fixture')), { code: 'NOT_FOUND' });
    const providerCalls = h.app.fixture.calls.length;
    const result = await transaction(h.app.db, client => reconcileGithubAccounts(client,h.vault,h.owner,h.project,'fixture'));
    assert.deepEqual(result, { retained: 1, merged: 1 });
    assert.equal(h.app.fixture.calls.length, providerCalls);
    assert.equal((await h.app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [duplicate.id])).rows[0].status, 'revoked');
    assert.equal((await h.app.db.query('SELECT id FROM credentials WHERE id=$1', [id])).rowCount, 0);
    assert.equal((await h.app.db.query('SELECT credential_id FROM connected_accounts WHERE id=$1', [account.id])).rows[0].credential_id, old.id);
    await assert.rejects(() => h.app.db.query(`INSERT INTO connected_accounts(workspace_id,project_id,owner_user_id,toolkit_slug,provider_account_ref,label,status,scopes,source,provider_installation_id)
      VALUES($1,$2,$3,'github',$4,'Duplicate','active','[]','fixture',1)`, [h.owner.workspaceId,h.project,h.owner.userId,account.provider_account_ref]), { code: '23505' });
    assert.deepEqual(await transaction(h.app.db, client => reconcileGithubAccounts(client,h.vault,h.owner,h.project,'fixture')), { retained: 1, merged: 0 });
  } finally { await h.app.close(); }
});
