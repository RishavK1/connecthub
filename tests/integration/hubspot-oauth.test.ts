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
import { hubspotOAuthAdapter } from '../../packages/integrations/src/hubspot-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { startHubspotOAuthFixture } from '../../packages/test-fixtures/src/hubspot-oauth.ts';
import type { OAuthAdapter } from '../../packages/integration-core/src/oauth.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('HubSpot encrypted OAuth lifecycle: replay denial, no installation requirement, one concurrent refresh, changed owner/scope reauth and unsupported cleanup audit', async () => {
  const app = await createApplication(config);
  const fixture = await startHubspotOAuthFixture('local');
  const origin = 'https://api.example.test';
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const real = hubspotOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri: `${origin}/v1/oauth/callback/hubspot`,
    boundary: { oauthHttp: () => boundedHttp({ base: fixture.origin, allowedHosts: [], token: '', oauthErrorResponses: true,
      fixture: { mode: 'local', exactOrigin: fixture.origin } }) } });
  const adapter: OAuthAdapter = { ...real, source: 'fixture' };
  try {
    const owner = await provision(app.db, `test:hubspot-oauth:${randomUUID()}`, 'HubSpot OAuth');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const states = oauthStateService(app.db, vault, origin, 'local');
    const callback = oauthCallbackService(app.db, vault, states, origin);
    const service = providerRefreshService(app.db, app.redis, vault);
    await assert.rejects(() => states.start(owner, project, real, 0), { code: 'UNAVAILABLE' });
    const create = async () => {
      const start = await states.start(owner, project, adapter, 0);
      const state = new URL(start.authorizationUrl).searchParams.get('state')!;
      const code = fixture.issueCode(start.authorizationUrl);
      const result = await callback(adapter, state, code);
      await assert.rejects(() => callback(adapter, state, code), { code: 'INVALID_INPUT' });
      return result.connection.id as string;
    };
    const expire = async (accountId: string) => {
      const row = (await app.db.query('SELECT c.* FROM credentials c JOIN connected_accounts a ON a.credential_id=c.id WHERE a.id=$1', [accountId])).rows[0];
      const context = { credentialId: row.id, workspaceId: owner.workspaceId, projectId: project, provider: 'hubspot', schemaVersion: 1 };
      const value = await vault.decrypt(row, context) as Record<string, unknown>;
      const envelope = await vault.encrypt({ ...value, expiresAt: Date.now() + 1000 }, context);
      await app.db.query('UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,version=version+1 WHERE id=$5 AND workspace_id=$6',
        [envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, row.id, owner.workspaceId]);
      return row.id as string;
    };
    const first = await create();
    const initial = await service.current(owner, project, first, adapter);
    assert.equal(initial.installationId, 0);
    assert.equal(initial.refreshExpiresAt, null);
    await expire(first);
    const count = fixture.calls.filter(call => call.grantType === 'refresh_token').length;
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, () => service.current(owner, project, first, adapter)));
    assert.ok(outcomes.some(outcome => outcome.status === 'fulfilled'));
    assert.equal(fixture.calls.filter(call => call.grantType === 'refresh_token').length, count + 1);
    const refreshed = await service.current(owner, project, first, adapter);
    assert.notEqual(refreshed.accessToken, initial.accessToken);
    assert.equal(refreshed.refreshToken, initial.refreshToken);
    await expire(first);
    fixture.setUser(999);
    await assert.rejects(() => service.current(owner, project, first, adapter), { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [first])).rows[0].status, 'needs_reauth');
    fixture.setUser(456);
    const second = await create();
    const credentialId = await expire(second);
    const ciphertext = (await app.db.query('SELECT ciphertext FROM credentials WHERE id=$1', [credentialId])).rows[0].ciphertext;
    fixture.setScopes(['oauth', 'crm.objects.contacts.read']);
    await assert.rejects(() => service.current(owner, project, second, adapter), { code: 'RECONNECT_REQUIRED' });
    assert.deepEqual((await app.db.query('SELECT ciphertext FROM credentials WHERE id=$1', [credentialId])).rows[0].ciphertext, ciphertext);
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [second])).rows[0].status, 'needs_reauth');
    fixture.setScopes(['oauth']);
    const failed = await states.start(owner, project, adapter, 0);
    await assert.rejects(() => callback(adapter, new URL(failed.authorizationUrl).searchParams.get('state')!, fixture.issueCode(failed.authorizationUrl)), { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query("SELECT count(*)::int n FROM audit_events WHERE workspace_id=$1 AND action='oauth.failed_exchange_cleanup_requires_review'", [owner.workspaceId])).rows[0].n, 1);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 2);
    assert.ok(!JSON.stringify(fixture.calls).includes(initial.refreshToken));
  } finally { await fixture.close(); await app.close(); }
});
