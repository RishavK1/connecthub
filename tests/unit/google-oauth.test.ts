import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { googleOAuthAdapter, googleScopes, type GoogleProvider } from '../../packages/integrations/src/google-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { startGoogleOAuthFixture } from '../../packages/test-fixtures/src/google-oauth.ts';
for (const provider of ['calendar', 'sheets', 'gmail'] as GoogleProvider[]) test(`Google ${provider} OAuth HTTP contract: exact scopes/PKCE, offline token, partial grant, refresh preservation/rotation, expiry/error mapping and explicit grant-wide revocation`, async () => {
  const fixture = await startGoogleOAuthFixture('local');
  const callbackUri = `https://api.example.test/v1/oauth/callback/${provider}`;
  const http = (token: string) => boundedHttp({ base: fixture.origin, allowedHosts: [], token, oauthErrorResponses: true, allowEmptySuccess: true,
    fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const adapter = googleOAuthAdapter({ provider, clientId: 'fixture-client.apps.googleusercontent.com', clientSecret: 'fixture-secret', callbackUri,
    boundary: { tokenHttp: () => http(''), apiHttp: token => http(token) } });
  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const authorizationUrl = adapter.authorizationUrl({ state, challenge, callbackUri });
  const exchange = (code: string) => adapter.exchange({ code, verifier, callbackUri });
  try {
    const url = new URL(authorizationUrl);
    assert.equal(url.origin, 'https://accounts.google.com');
    assert.deepEqual(url.searchParams.get('scope')?.split(' '), [...googleScopes[provider]]);
    assert.equal(url.searchParams.get('include_granted_scopes'), 'false');
    assert.equal(url.searchParams.get('access_type'), 'offline');
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(url.searchParams.get('client_secret'), null);
    assert.equal(adapter.revocationScope, 'grant');
    for (const callbackUri of ['http://api.example.test/v1/oauth/callback/' + provider,
      'https://api.example.test/v1/oauth/callback/' + provider + '?redirect=evil',
      'https://user:password@api.example.test/v1/oauth/callback/' + provider]) {
      assert.throws(() => googleOAuthAdapter({ provider, clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri }));
    }
    const code = fixture.issueCode(authorizationUrl);
    const tokens = await exchange(code);
    assert.equal(tokens.refreshExpiresAt, null);
    assert.equal((await adapter.identify(tokens, 0)).reference, 'google-immutable-sub-123');
    if (provider === 'gmail') assert.equal((await adapter.identify(tokens, 0)).senderEmail, 'fixture@example.test');
    await assert.rejects(() => exchange(code), { code: 'RECONNECT_REQUIRED' });
    const refreshed = await adapter.refresh(tokens);
    assert.equal(refreshed.refreshToken, tokens.refreshToken);
    assert.deepEqual(refreshed.grantedScopes, tokens.grantedScopes);
    assert.notEqual(refreshed.accessToken, tokens.accessToken);
    fixture.setRotateRefresh(true);
    const rotated = await adapter.refresh(refreshed);
    assert.notEqual(rotated.refreshToken, refreshed.refreshToken);
    fixture.setRefreshExpiry(600);
    const expiring = await exchange(fixture.issueCode(authorizationUrl));
    assert.ok(expiring.refreshExpiresAt! > Date.now());
    fixture.setRefreshExpiry(undefined);
    fixture.setRotateRefresh(false);
    const sameExpiry = await adapter.refresh(expiring);
    assert.equal(sameExpiry.refreshExpiresAt, expiring.refreshExpiresAt);
    fixture.setOmitExchangeRefresh(true);
    await assert.rejects(() => exchange(fixture.issueCode(authorizationUrl)), { code: 'RECONNECT_REQUIRED' });
    fixture.setOmitExchangeRefresh(false);
    const partial = await exchange(fixture.issueCode(authorizationUrl, ['openid', googleScopes[provider][2]!, 'https://www.googleapis.com/auth/drive']));
    assert.ok(!partial.grantedScopes?.includes('https://www.googleapis.com/auth/drive'));
    assert.deepEqual((await adapter.identify(partial, 0)).permissions, [googleScopes[provider][2]]);
    fixture.setRefreshScopeOmitted(false);
    fixture.setRefreshedScopes(['openid', googleScopes[provider][2]!]);
    const reduced = await adapter.refresh(sameExpiry);
    assert.deepEqual(reduced.grantedScopes, ['openid', googleScopes[provider][2]]);
    fixture.setRefreshedScopes(undefined);
    fixture.setRefreshScopeOmitted(true);
    await assert.rejects(() => exchange(fixture.issueCode(authorizationUrl, ['openid'])), { code: 'RECONNECT_REQUIRED' });
    for (const [error, expected] of [['invalid_grant', 'RECONNECT_REQUIRED'], ['invalid_client', 'UNAVAILABLE'], ['server_error', 'PROVIDER_ERROR']] as const) {
      fixture.setOAuthError(error);
      const count = fixture.calls.length;
      await assert.rejects(() => adapter.refresh(sameExpiry), { code: expected });
      assert.equal(fixture.calls.length, count + 1);
    }
    fixture.setOAuthError('');
    const count = fixture.calls.length;
    await assert.rejects(() => adapter.refresh({ ...tokens, refreshExpiresAt: Date.now() - 1 }), { code: 'RECONNECT_REQUIRED' });
    assert.equal(fixture.calls.length, count);
    await assert.rejects(() => adapter.exchange({ code: 'fixture', verifier, callbackUri: 'https://evil.example/callback' }), { code: 'INVALID_INPUT' });
    assert.equal(await adapter.revoke(sameExpiry), 'revoked');
    await assert.rejects(() => adapter.identify(sameExpiry, 0), { code: 'RECONNECT_REQUIRED' });
    assert.ok(!JSON.stringify(fixture.calls).includes(tokens.accessToken));
  } finally { await fixture.close(); }
});
