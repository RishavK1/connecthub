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
import { linearOAuthAdapter } from '../../packages/integrations/src/linear-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { startLinearOAuthFixture } from '../../packages/test-fixtures/src/linear-oauth.ts';
import type { OAuthAdapter } from '../../packages/integration-core/src/oauth.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('Linear encrypted OAuth lifecycle persists rotating pair atomically, coordinates concurrent refresh and rejects permission loss without stale overwrite', async () => {
  const app = await createApplication(config);
  const fixture = await startLinearOAuthFixture('local');
  const origin = 'https://api.example.test';
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const http = (token = '') => boundedHttp({ base: fixture.origin, allowedHosts: [], token, oauthErrorResponses: true,
    allowEmptySuccess: true, fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const real = linearOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri: `${origin}/v1/oauth/callback/linear`,
    boundary: { oauthHttp: () => http(), apiHttp: token => http(token) } });
  const adapter: OAuthAdapter = { ...real, source: 'fixture' };
  try {
    const owner = await provision(app.db, `test:linear-oauth:${randomUUID()}`, 'Linear OAuth');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const states = oauthStateService(app.db, vault, origin, 'local');
    const start = await states.start(owner, project, adapter, 0);
    const state = new URL(start.authorizationUrl).searchParams.get('state')!;
    const code = fixture.issueCode(start.authorizationUrl);
    const callback = oauthCallbackService(app.db, vault, states, origin);
    const completed = await callback(adapter, state, code);
    await assert.rejects(() => callback(adapter, state, code), { code: 'INVALID_INPUT' });
    const row = (await app.db.query('SELECT c.* FROM credentials c JOIN connected_accounts a ON a.credential_id=c.id WHERE a.id=$1', [completed.connection.id])).rows[0];
    const context = { credentialId: row.id, workspaceId: owner.workspaceId, projectId: project, provider: 'linear', schemaVersion: 1 };
    const service = providerRefreshService(app.db, app.redis, vault);
    const first = await service.current(owner, project, completed.connection.id, adapter);
    const expire = async () => {
      const current = (await app.db.query('SELECT * FROM credentials WHERE id=$1', [row.id])).rows[0];
      const value = await vault.decrypt(current, context) as Record<string, unknown>;
      const envelope = await vault.encrypt({ ...value, expiresAt: Date.now() + 1000 }, context);
      await app.db.query('UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,version=version+1 WHERE id=$5 AND workspace_id=$6',
        [envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, row.id, owner.workspaceId]);
    };
    await expire();
    const before = fixture.calls.filter(call => call.grantType === 'refresh_token').length;
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, () => service.current(owner, project, completed.connection.id, adapter)));
    assert.ok(outcomes.some(outcome => outcome.status === 'fulfilled'));
    assert.equal(fixture.calls.filter(call => call.grantType === 'refresh_token').length, before + 1);
    const rotated = await service.current(owner, project, completed.connection.id, adapter);
    assert.notEqual(rotated.accessToken, first.accessToken);
    assert.notEqual(rotated.refreshToken, first.refreshToken);
    assert.ok(rotated.refreshExpiresAt! > Date.now() + 29 * 86400000);
    await expire();
    const previous = (await app.db.query('SELECT ciphertext FROM credentials WHERE id=$1', [row.id])).rows[0].ciphertext;
    fixture.setScope('read');
    await assert.rejects(() => service.current(owner, project, completed.connection.id, adapter), { code: 'RECONNECT_REQUIRED' });
    assert.deepEqual((await app.db.query('SELECT ciphertext FROM credentials WHERE id=$1', [row.id])).rows[0].ciphertext, previous);
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [completed.connection.id])).rows[0].status, 'needs_reauth');
    assert.equal(await app.redis.exists(`refresh:${owner.workspaceId}:${project}:${completed.connection.id}`), 0);
  } finally { await fixture.close(); await app.close(); }
});
