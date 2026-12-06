import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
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
