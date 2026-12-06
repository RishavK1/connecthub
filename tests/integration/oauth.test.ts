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
import { githubOAuthAdapter } from '../../packages/integrations/src/github-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { rewrapCredentialBatch } from '../../apps/api/src/modules/vault/rotation.ts';
import type { OAuthAdapter } from '../../packages/integration-core/src/oauth.ts';
import { AppError } from '../../packages/contracts/src/index.ts';
import { transaction } from '../../packages/database/src/index.ts';
import { expireOAuthTransactions } from '../../apps/api/src/modules/maintenance/oauth.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('OAuth tests require isolated local Compose DB');

test('OAuth GitHub documented exchange over HTTP fixture: PKCE, tenant/state binding, replay, refresh CAS, revocation and key rewrap', async () => {
  const app = await createApplication(config);
  const origin = 'https://api.example.test';
  const callbackUri = `${origin}/v1/oauth/callback/github`;
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const http = (token: string, basic = false) => boundedHttp({
    base: app.fixture.origin, allowedHosts: [], token: basic ? '' : token,
    fixture: { mode: 'local', exactOrigin: app.fixture.origin },
    headers: basic ? { Authorization: `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}` } : {},
  });
  const realAdapter = githubOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri, boundary: { tokenHttp: http(''), apiHttp: http } });
  // Explicit fixture-only test wrapper, never deployed or used as a network fallback.
  const adapter: OAuthAdapter = { ...realAdapter, source: 'fixture' };
  const owner = await provision(app.db, `test:oauth:${randomUUID()}`, 'OAuth fixture test');
  const other = await provision(app.db, `test:oauth-other:${randomUUID()}`, 'Other OAuth owner');
  const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
  const states = oauthStateService(app.db, vault, origin, 'local');
  const callback = oauthCallbackService(app.db, vault, states, origin);
  try {
    await assert.rejects(() => states.start(owner, project, realAdapter, 1), { code: 'UNAVAILABLE' });
    const started = await states.start(owner, project, adapter, 1);
    const authorization = new URL(started.authorizationUrl);
    assert.equal(authorization.origin, 'https://github.com');
    assert.equal(authorization.searchParams.get('scope'), 'offline_access');
    assert.equal(authorization.searchParams.get('code_challenge_method'), 'S256');
    const state = authorization.searchParams.get('state')!;
    const challenge = authorization.searchParams.get('code_challenge')!;
    const snapshot = await app.db.query('SELECT state_hash,verifier_credential_id FROM oauth_transactions WHERE workspace_id=$1', [owner.workspaceId]);
    assert.ok(!JSON.stringify(snapshot.rows).includes(state));
    const mismatch = { state, provider: 'github', callbackUri };
    await assert.rejects(() => states.consume({ ...mismatch, initiatingPrincipal: other }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => states.consume({ ...mismatch, callbackUri: 'https://evil.example/callback' }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => states.consume({ ...mismatch, provider: 'notion' }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => states.consume({ ...mismatch, state: 'x'.repeat(43) }), { code: 'INVALID_INPUT' });
    const code = app.fixture.issueCode(challenge, callbackUri);
    const completed = await callback(adapter, state, code);
    assert.equal(completed.returnPath, '/app/connections');
    assert.equal(completed.connection.source, 'fixture');
    const beforeWrongReconnect = app.fixture.calls.length;
    await assert.rejects(() => connectionService(config, app.db, app.fixture).reconnectFixture(owner, project, completed.connection.id), { code: 'UNAVAILABLE' });
    assert.equal(app.fixture.calls.length, beforeWrongReconnect); // OAuth credentials cannot be downgraded to static fixtures.
    await assert.rejects(() => callback(adapter, state, code), { code: 'INVALID_INPUT' });
    assert.equal((await app.db.query('SELECT id FROM credentials WHERE id=$1', [snapshot.rows[0].verifier_credential_id])).rowCount, 0);
    const refresh = providerRefreshService(app.db, app.redis, vault);
    const first = await refresh.current(owner, project, completed.connection.id, adapter);
    assert.ok(first.accessToken.startsWith('ghu_'));
    // Re-encrypt near-expiry payload without exposing tokens, then refresh concurrently.
    const saved = (await app.db.query('SELECT c.* FROM credentials c JOIN connected_accounts a ON a.credential_id=c.id WHERE a.id=$1', [completed.connection.id])).rows[0];
    const context = { credentialId: saved.id, workspaceId: owner.workspaceId, projectId: project, provider: 'github', schemaVersion: 1 };
    const expired = await vault.encrypt({ ...first, expiresAt: Date.now() + 1000 }, context);
    await app.db.query('UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,key_id=$5,version=version+1 WHERE id=$6', [expired.ciphertext, expired.nonce, expired.tag, expired.wrapped_dek, expired.key_id, saved.id]);
    const count = app.fixture.calls.filter(call => call.path === '/login/oauth/access_token').length;
    const outcomes = await Promise.allSettled(Array.from({ length: 5 }, () => refresh.current(owner, project, completed.connection.id, adapter)));
    assert.ok(outcomes.some(outcome => outcome.status === 'fulfilled'));
    assert.equal(app.fixture.calls.filter(call => call.path === '/login/oauth/access_token').length - count, 1);
    const refreshed = await refresh.current(owner, project, completed.connection.id, adapter);
    assert.notEqual(refreshed.accessToken, first.accessToken);
    const newWrapper = localKeyWrapper('9'.repeat(64), 'local', 'local-rotation-test');
    const rotated = await rewrapCredentialBatch(app.db, localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local', config.LOCAL_VAULT_KEY_ID), newWrapper, { workspaceId: owner.workspaceId, oldKeyId: config.LOCAL_VAULT_KEY_ID, limit: 10 });
    assert.equal(rotated.rotated, 1);
    const newRow = (await app.db.query('SELECT * FROM credentials WHERE id=$1', [saved.id])).rows[0];
    assert.equal(newRow.key_id, 'local-rotation-test');
    const decrypted = await credentialVault(newWrapper).decrypt(newRow, context);
    assert.deepEqual(decrypted, refreshed);
    await assert.rejects(() => vault.decrypt(newRow, context));
    assert.equal(await adapter.revoke(refreshed), 'revoked');
    await assert.rejects(() => adapter.identify(refreshed, 1), { code: 'RECONNECT_REQUIRED' });
    const expiredStart = new URL((await states.start(owner, project, adapter, 1)).authorizationUrl);
    await app.db.query("UPDATE oauth_transactions SET expires_at=now()-interval '1 second' WHERE workspace_id=$1 AND consumed_at IS NULL", [owner.workspaceId]);
    await assert.rejects(() => callback(adapter, expiredStart.searchParams.get('state')!, 'unused'), { code: 'INVALID_INPUT' });
    const activeStart = new URL((await states.start(owner, project, adapter, 1)).authorizationUrl);
    await transaction(app.db, async client => {
      const records = (await client.query('SELECT state_hash,verifier_credential_id,expires_at FROM oauth_transactions WHERE workspace_id=$1 AND consumed_at IS NULL ORDER BY expires_at', [owner.workspaceId])).rows;
      const expiredRecord = records[0];
      const activeRecord = records[1];
      assert.ok(expiredRecord?.verifier_credential_id && activeRecord?.verifier_credential_id);
      await client.query("UPDATE oauth_transactions SET expires_at='1970-01-01T00:00:00Z' WHERE state_hash=$1", [expiredRecord.state_hash]);
      const cleanup = await expireOAuthTransactions(client);
      assert.ok(cleanup.transactionsRemoved >= 1 && cleanup.transactionsRemoved <= 100);
      assert.ok(cleanup.credentialsRemoved >= 1 && cleanup.credentialsRemoved <= 100);
      assert.equal((await client.query('SELECT id FROM credentials WHERE id=$1', [expiredRecord.verifier_credential_id])).rowCount, 0);
      assert.equal((await client.query('SELECT state_hash FROM oauth_transactions WHERE state_hash=$1', [expiredRecord.state_hash])).rowCount, 0);
      assert.equal((await client.query('SELECT id FROM credentials WHERE id=$1', [activeRecord.verifier_credential_id])).rowCount, 1);
      assert.equal((await client.query('SELECT id FROM credentials WHERE id=$1', [saved.id])).rowCount, 1); // Permanent rotated account credential.
    });
    const activeState = activeStart.searchParams.get('state')!;
    assert.ok((await states.consume({ state: activeState, provider: 'github', callbackUri })).verifier);
  } finally { await app.close(); }
});

test('OAuth refresh rejects invalid grants, identity/scope changes, concurrent revocation and stale versions without saving rotated tokens', async () => {
  const app = await createApplication(config);
  const origin = 'https://api.example.test';
  const callbackUri = `${origin}/v1/oauth/callback/github`;
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const http = (token: string) => boundedHttp({ base: app.fixture.origin, allowedHosts: [], token, fixture: { mode: 'local', exactOrigin: app.fixture.origin } });
  const real = githubOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri, boundary: { tokenHttp: http(''), apiHttp: http } });
  const adapter: OAuthAdapter = { ...real, source: 'fixture' };
  const owner = await provision(app.db, `test:refresh-races:${randomUUID()}`, 'Refresh race test');
  const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
  const states = oauthStateService(app.db, vault, origin, 'local');
  const callback = oauthCallbackService(app.db, vault, states, origin);
  const refresh = providerRefreshService(app.db, app.redis, vault);
  try {
    for (const scenario of ['invalid_grant', 'revocation', 'version_conflict', 'identity_changed', 'permissions_lost'] as const) {
      const authorization = new URL((await states.start(owner, project, adapter, 1)).authorizationUrl);
      const completed = await callback(adapter, authorization.searchParams.get('state')!, app.fixture.issueCode(authorization.searchParams.get('code_challenge')!, callbackUri));
      const row = (await app.db.query('SELECT c.* FROM credentials c JOIN connected_accounts a ON a.credential_id=c.id WHERE a.id=$1', [completed.connection.id])).rows[0];
      const context = { credentialId: row.id, workspaceId: owner.workspaceId, projectId: project, provider: 'github', schemaVersion: 1 };
      const initial = await vault.decrypt(row, context) as Record<string, unknown>;
      const envelope = await vault.encrypt({ ...initial, expiresAt: Date.now() + 1000 }, context);
      await app.db.query('UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,version=version+1 WHERE id=$5', [envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, row.id]);
      const before = (await app.db.query('SELECT * FROM credentials WHERE id=$1', [row.id])).rows[0];
      let entered!: () => void;
      let release!: () => void;
      const started = new Promise<void>(resolve => { entered = resolve; });
      const gate = new Promise<void>(resolve => { release = resolve; });
      const controlled: OAuthAdapter = { ...adapter, async refresh(credential) {
        entered();
        await gate;
        if (scenario === 'invalid_grant') throw new AppError('RECONNECT_REQUIRED', 'Fixture invalid grant.', 403);
        return adapter.refresh(credential);
      }, async identify(tokens, installationId) {
        const identity = await adapter.identify(tokens, installationId);
        if (scenario === 'identity_changed') return { ...identity, reference: 'different-owner' };
        if (scenario === 'permissions_lost') return { ...identity, permissions: [] };
        return identity;
      } };
      const pending = refresh.current(owner, project, completed.connection.id, controlled);
      const needsReauth = ['invalid_grant', 'identity_changed', 'permissions_lost'].includes(scenario);
      const rejected = assert.rejects(pending, { code: needsReauth ? 'RECONNECT_REQUIRED' : 'CONFLICT' });
      await started;
      try {
        if (scenario === 'revocation') await app.db.query("UPDATE connected_accounts SET status='revoked' WHERE id=$1 AND workspace_id=$2", [completed.connection.id, owner.workspaceId]);
        if (scenario === 'version_conflict') await app.db.query('UPDATE credentials SET version=version+1 WHERE id=$1 AND workspace_id=$2', [row.id, owner.workspaceId]);
      } finally { release(); }
      await rejected;
      const after = (await app.db.query('SELECT * FROM credentials WHERE id=$1', [row.id])).rows[0];
      assert.deepEqual(after.ciphertext, before.ciphertext);
      assert.equal(await app.redis.exists(`refresh:${owner.workspaceId}:${project}:${completed.connection.id}`), 0);
      const account = (await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [completed.connection.id])).rows[0];
      assert.equal(account.status, needsReauth ? 'needs_reauth' : scenario === 'revocation' ? 'revoked' : 'active');
    }
  } finally { await app.close(); }
});
