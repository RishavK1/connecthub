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
import { notionOAuthAdapter } from '../../packages/integrations/src/notion-oauth.ts';
import { slackOAuthAdapter } from '../../packages/integrations/src/slack-oauth.ts';
import { notionManifest } from '../../packages/integrations/src/notion.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { startWorkspaceOAuthFixture } from '../../packages/test-fixtures/src/workspace-oauth.ts';
import type { OAuthAdapter } from '../../packages/integration-core/src/oauth.ts';
import { providerOAuthService } from '../../apps/api/src/modules/oauth/service.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
for (const provider of ['notion', 'slack'] as const) test(`${provider} encrypted OAuth lifecycle: expiry semantics, forced/near-expiry refresh, pair persistence and changed identity`, async () => {
  const app = await createApplication(config);
  const fixture = await startWorkspaceOAuthFixture('local', provider);
  const origin = 'https://api.example.test';
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const http = (token: string, basic = false) => boundedHttp({ base: fixture.origin, allowedHosts: [], token,
    headers: { ...(provider === 'notion' ? { 'Notion-Version': notionManifest.apiVersion } : {}),
      ...(basic ? { Authorization: `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}` } : {}) },
    oauthErrorResponses: true, fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const options = { clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri: `${origin}/v1/oauth/callback/${provider}`,
    boundary: { oauthHttp: () => http('', true), apiHttp: (token: string) => http(token) } };
  const real = provider === 'notion' ? notionOAuthAdapter({ ...options, verifiedCapabilities: ['content:read', 'content:insert'] }) : slackOAuthAdapter(options);
  const adapter: OAuthAdapter = { ...real, source: 'fixture' };
  try {
    const owner = await provision(app.db, `test:${provider}-oauth:${randomUUID()}`, 'Workspace OAuth');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const states = oauthStateService(app.db, vault, origin, 'local');
    const start = await states.start(owner, project, adapter, 0);
    const callback = oauthCallbackService(app.db, vault, states, origin);
    const state = new URL(start.authorizationUrl).searchParams.get('state')!;
    const code = fixture.issueCode(start.authorizationUrl);
    const completed = await callback(adapter, state, code);
    await assert.rejects(() => callback(adapter, state, code), { code: 'INVALID_INPUT' });
    const service = providerRefreshService(app.db, app.redis, vault);
    const first = await service.current(owner, project, completed.connection.id, adapter);
    assert.equal(first.expiresAt === null, provider === 'notion');
    const row = (await app.db.query('SELECT c.* FROM credentials c JOIN connected_accounts a ON a.credential_id=c.id WHERE a.id=$1', [completed.connection.id])).rows[0];
    const context = { credentialId: row.id, workspaceId: owner.workspaceId, projectId: project, provider, schemaVersion: 1 };
    assert.ok(!JSON.stringify(row).includes(first.accessToken));
    assert.ok(!JSON.stringify(await vault.decrypt(row, context)).includes('user-token-must-not-persist'));
    if (provider === 'slack') {
      const envelope = await vault.encrypt({ ...first, expiresAt: Date.now() + 1000 }, context);
      await app.db.query('UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,version=version+1 WHERE id=$5',
        [envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, row.id]);
    }
    let release!: () => void;
    let entered!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    const ready = new Promise<void>(resolve => { entered = resolve; });
    fixture.setTokenBarrier(async () => { entered(); await gate; });
    const count = fixture.calls.filter(call => call.grantType === 'refresh_token').length;
    const pending = service.current(owner, project, completed.connection.id, adapter, { force: provider === 'notion' });
    try {
      await ready;
      await assert.rejects(() => service.current(owner, project, completed.connection.id, adapter, { force: true }), { code: 'CONFLICT' });
    } finally { release(); }
    const rotated = await pending;
    fixture.setTokenBarrier(undefined);
    assert.equal(fixture.calls.filter(call => call.grantType === 'refresh_token').length, count + 1);
    assert.notEqual(rotated.refreshToken, first.refreshToken);
    assert.notEqual(rotated.accessToken, first.accessToken);
    assert.equal(rotated.expiresAt === null, provider === 'notion');
    assert.equal((await app.db.query('SELECT expires_at FROM connected_accounts WHERE id=$1', [completed.connection.id])).rows[0].expires_at === null, provider === 'notion');
    const stored = await service.current(owner, project, completed.connection.id, adapter);
    assert.deepEqual(stored, rotated);
    const oauth = providerOAuthService(app.db, app.redis, vault, { apiOrigin: origin, mode: 'local',
      bindings: [{ adapter, providerHttp: token => http(token) }] });
    const providerContext = await oauth.providerContext(owner, project, completed.connection.id, randomUUID(), provider);
    fixture.expireAccessTokens();
    const before401 = fixture.calls.filter(call => call.grantType === 'refresh_token').length;
    const request = provider === 'notion' ? { method: 'GET' as const, path: '/v1/users/me', safeRead: true } :
      { method: 'POST' as const, path: '/api/auth.test', body: {}, safeRead: true };
    await providerContext.http.request(request);
    // An older context can use the newly persisted pair without rotating it a
    // second time after its own access token has already been replaced.
    await providerContext.http.request(request);
    assert.equal(fixture.calls.filter(call => call.grantType === 'refresh_token').length, before401 + 1);
    await assert.rejects(() => providerContext.http.request({ ...request, safeRead: false }), { code: 'RECONNECT_REQUIRED' });
    assert.equal(fixture.calls.filter(call => call.grantType === 'refresh_token').length, before401 + 1);
    fixture.setIdentityMismatch(true);
    await assert.rejects(() => service.current(owner, project, completed.connection.id, adapter, { force: true }), { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [completed.connection.id])).rows[0].status, 'needs_reauth');
    assert.equal(await app.redis.exists(`refresh:${owner.workspaceId}:${project}:${completed.connection.id}`), 0);
  } finally { await fixture.close(); await app.close(); }
});
