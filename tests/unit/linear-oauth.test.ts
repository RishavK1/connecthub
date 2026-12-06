import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { linearOAuthAdapter, linearOAuthScopes } from '../../packages/integrations/src/linear-oauth.ts';
import { startLinearOAuthFixture } from '../../packages/test-fixtures/src/linear-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
test('Linear OAuth user actor/S256/targeted scopes, rotating pair and30-day lifetime, legacy scope arrays, expired/replayed grant and explicit revoke', async () => {
  const fixture = await startLinearOAuthFixture('local');
  const callbackUri = 'https://api.example.test/v1/oauth/callback/linear';
  const http = (token = '') => boundedHttp({ base: fixture.origin, allowedHosts: [], token, oauthErrorResponses: true,
    allowEmptySuccess: true, fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const adapter = linearOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri,
    boundary: { oauthHttp: () => http(), apiHttp: token => http(token) } });
  const verifier = randomBytes(32).toString('base64url');
  const url = adapter.authorizationUrl({ state: randomBytes(32).toString('base64url'), challenge: createHash('sha256').update(verifier).digest('base64url'), callbackUri });
  const exchange = (code: string) => adapter.exchange({ code, verifier, callbackUri });
  try {
    assert.equal(new URL(url).searchParams.get('actor'), 'user');
    assert.equal(new URL(url).searchParams.get('scope'), linearOAuthScopes.join(','));
    assert.equal(new URL(url).searchParams.get('code_challenge_method'), 'S256');
    const code = fixture.issueCode(url);
    const first = await exchange(code);
    assert.ok(first.refreshExpiresAt! > Date.now() + 29 * 86400000);
    assert.equal((await adapter.identify(first, 0)).reference, '12345678-1234-4234-8234-123456789abc');
    await assert.rejects(() => exchange(code), { code: 'RECONNECT_REQUIRED' });
    const next = await adapter.refresh(first);
    assert.notEqual(next.refreshToken, first.refreshToken);
    await assert.rejects(() => adapter.refresh(first), { code: 'RECONNECT_REQUIRED' });
    fixture.setScope(['read', 'comments:create', 'admin']);
    const partial = await exchange(fixture.issueCode(url));
    assert.deepEqual((await adapter.identify(partial, 0)).permissions, ['read', 'comments:create']);
    const before = fixture.calls.length;
    await assert.rejects(() => adapter.refresh({ ...next, refreshExpiresAt: Date.now() - 1 }), { code: 'RECONNECT_REQUIRED' });
    assert.equal(fixture.calls.length, before);
    fixture.setOmitRefresh(true);
    await assert.rejects(() => exchange(fixture.issueCode(url)), { code: 'RECONNECT_REQUIRED' });
    fixture.setOmitRefresh(false);
    for (const [error, expected] of [['invalid_grant', 'RECONNECT_REQUIRED'], ['invalid_client', 'UNAVAILABLE'], ['server_error', 'PROVIDER_ERROR']] as const) {
      fixture.setError(error);
      const count = fixture.calls.length;
      await assert.rejects(() => adapter.refresh(next), { code: expected });
      assert.equal(fixture.calls.length, count + 1);
    }
    fixture.setError('');
    assert.equal(await adapter.revoke(next), 'revoked');
    await assert.rejects(() => adapter.identify(next, 0), { code: 'RECONNECT_REQUIRED' });
    await assert.rejects(() => adapter.revoke(next), { code: 'PROVIDER_ERROR' });
    assert.ok(!JSON.stringify(fixture.calls).includes(next.accessToken));
  } finally { await fixture.close(); }
});
