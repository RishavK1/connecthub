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
import { googleOAuthAdapter, googleScopes, type GoogleProvider } from '../../packages/integrations/src/google-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { startGoogleOAuthFixture } from '../../packages/test-fixtures/src/google-oauth.ts';
import type { OAuthAdapter } from '../../packages/integration-core/src/oauth.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
for (const provider of ['calendar', 'sheets', 'gmail'] as GoogleProvider[]) test(`${provider} OAuth persistence: encrypted state/tokens, no-installation flow, replay denial, concurrent refresh and revoked-grant status`, async () => {
  const app = await createApplication(config);
  const fixture = await startGoogleOAuthFixture('local');
  const origin = 'https://api.example.test';
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const http = (token: string) => boundedHttp({ base: fixture.origin, allowedHosts: [], token,
    oauthErrorResponses: true, allowEmptySuccess: true, fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const real = googleOAuthAdapter({ provider, clientId: 'fixture-client.apps.googleusercontent.com', clientSecret: 'fixture-secret',
    callbackUri: `${origin}/v1/oauth/callback/${provider}`, boundary: { tokenHttp: () => http(''), apiHttp: token => http(token) } });
  const adapter: OAuthAdapter = { ...real, source: 'fixture' };
  try {
    const owner = await provision(app.db, `test:google-oauth:${randomUUID()}`, 'Google OAuth fixture');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const states = oauthStateService(app.db, vault, origin, 'local');
    const callback = oauthCallbackService(app.db, vault, states, origin);
    await assert.rejects(() => states.start(owner, project, real, 0), { code: 'UNAVAILABLE' });
    const start = await states.start(owner, project, adapter, 0);
    const state = new URL(start.authorizationUrl).searchParams.get('state')!;
    const code = fixture.issueCode(start.authorizationUrl);
    const completed = await callback(adapter, state, code);
    await assert.rejects(() => callback(adapter, state, code), { code: 'INVALID_INPUT' });
    const row = (await app.db.query('SELECT c.* FROM credentials c JOIN connected_accounts a ON a.credential_id=c.id WHERE a.id=$1', [completed.connection.id])).rows[0];
    const context = { credentialId: row.id, workspaceId: owner.workspaceId, projectId: project, provider, schemaVersion: 1 };
    const refresh = providerRefreshService(app.db, app.redis, vault);
    const initial = await refresh.current(owner, project, completed.connection.id, adapter);
    assert.equal(initial.installationId, 0);
    assert.equal(initial.refreshExpiresAt, null);
    if (provider === 'gmail') assert.equal(initial.senderEmail, 'fixture@example.test');
    assert.ok(!JSON.stringify(row).includes(initial.accessToken));
    const expire = async () => {
      const current = (await app.db.query('SELECT * FROM credentials WHERE id=$1', [row.id])).rows[0];
      const plain = await vault.decrypt(current, context) as Record<string, unknown>;
      const envelope = await vault.encrypt({ ...plain, expiresAt: Date.now() + 1000 }, context);
      await app.db.query('UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,version=version+1 WHERE id=$5 AND workspace_id=$6',
        [envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, row.id, owner.workspaceId]);
    };
    await expire();
    const count = fixture.calls.filter(call => call.grantType === 'refresh_token').length;
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, () => refresh.current(owner, project, completed.connection.id, adapter)));
    assert.ok(outcomes.some(outcome => outcome.status === 'fulfilled'));
    assert.equal(fixture.calls.filter(call => call.grantType === 'refresh_token').length, count + 1);
    const updated = await refresh.current(owner, project, completed.connection.id, adapter);
    assert.notEqual(updated.accessToken, initial.accessToken);
    assert.equal(updated.refreshToken, initial.refreshToken);
    assert.equal(updated.refreshExpiresAt, null);
    if (provider === 'gmail') assert.equal(updated.senderEmail, initial.senderEmail);
    await expire();
    fixture.setOAuthError('invalid_grant');
    await assert.rejects(() => refresh.current(owner, project, completed.connection.id, adapter), { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [completed.connection.id])).rows[0].status, 'needs_reauth');
    assert.equal(await app.redis.exists(`refresh:${owner.workspaceId}:${project}:${completed.connection.id}`), 0);
    const serialized = JSON.stringify((await app.db.query('SELECT action,target_type FROM audit_events WHERE workspace_id=$1', [owner.workspaceId])).rows);
    assert.ok(!serialized.includes(initial.refreshToken) && !serialized.includes(initial.accessToken));
  } finally { await fixture.close(); await app.close(); }
});

test('Google callback identity failure preserves other project grants and surfaces failure, never swallowed by rollback cleanup', async () => {
  const app = await createApplication(config);
  const fixture = await startGoogleOAuthFixture('local');
  const origin = 'https://api.example.test';
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const http = (token: string) => boundedHttp({ base: fixture.origin, allowedHosts: [], token, oauthErrorResponses: true,
    allowEmptySuccess: true, fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const real = googleOAuthAdapter({ provider: 'gmail', clientId: 'fixture-client.apps.googleusercontent.com', clientSecret: 'fixture-secret',
    callbackUri: `${origin}/v1/oauth/callback/gmail`, boundary: { tokenHttp: () => http(''), apiHttp: token => http(token) } });
  const adapter: OAuthAdapter = { ...real, source: 'fixture' };
  try {
    const owner = await provision(app.db, `test:google-cleanup:${randomUUID()}`, 'Google cleanup');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const states = oauthStateService(app.db, vault, origin, 'local');
    const start = await states.start(owner, project, adapter, 0);
    // gmail.send alone cannot verify the sender through Gmail profile. This
    // partial consent must fail, not become a fake active connection.
    const code = fixture.issueCode(start.authorizationUrl, ['openid', googleScopes.gmail[4]!]);
    const state = new URL(start.authorizationUrl).searchParams.get('state')!;
    await assert.rejects(() => oauthCallbackService(app.db, vault, states, origin)(adapter, state, code), { code: 'PERMISSION_REQUIRED' });
    assert.equal(fixture.calls.filter(call => call.path === '/revoke').length, 0);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM audit_events WHERE workspace_id=$1 AND action='oauth.failed_exchange_cleanup_requires_review'", [owner.workspaceId])).rows[0].n, 1);
  } finally { await fixture.close(); await app.close(); }
});
