import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { notionOAuthAdapter } from '../../packages/integrations/src/notion-oauth.ts';
import { slackOAuthAdapter, slackOAuthScopes } from '../../packages/integrations/src/slack-oauth.ts';
import { notionManifest } from '../../packages/integrations/src/notion.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { startWorkspaceOAuthFixture } from '../../packages/test-fixtures/src/workspace-oauth.ts';
for (const provider of ['notion', 'slack'] as const) test(`${provider} OAuth HTTP: exact callback, Basic credentials, verified identity, rotating pair, replay/error/no-retry and truthful revoke`, async () => {
  const fixture = await startWorkspaceOAuthFixture('local', provider);
  const callbackUri = `https://api.example.test/v1/oauth/callback/${provider}`;
  const header = provider === 'notion' ? { 'Notion-Version': notionManifest.apiVersion } : {};
  const http = (token: string, basic = false) => boundedHttp({ base: fixture.origin, allowedHosts: [], token,
    headers: { ...header, ...(basic ? { Authorization: `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}` } : {}) },
    oauthErrorResponses: true, fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const options = { clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri,
    boundary: { oauthHttp: () => http('', true), apiHttp: (token: string) => http(token) } };
  const adapter = provider === 'notion' ? notionOAuthAdapter({ ...options, verifiedCapabilities: ['content:read', 'content:insert'] }) : slackOAuthAdapter(options);
  const verifier = randomBytes(32).toString('base64url');
  const authorization = adapter.authorizationUrl({ state: randomBytes(32).toString('base64url'), challenge: createHash('sha256').update(verifier).digest('base64url'), callbackUri });
  const exchange = (code = fixture.issueCode(authorization)) => adapter.exchange({ code, verifier, callbackUri });
  try {
    assert.equal(new URL(authorization).searchParams.get('client_secret'), null);
    assert.equal(new URL(authorization).searchParams.get('user_scope'), null);
    assert.equal(new URL(authorization).searchParams.get('code_challenge_method'), provider === 'slack' ? 'S256' : null);
    if (provider === 'slack') assert.equal(new URL(authorization).searchParams.get('scope'), slackOAuthScopes.join(','));
    else {
      assert.equal(new URL(authorization).searchParams.get('scope'), null);
      assert.throws(() => notionOAuthAdapter({ ...options, verifiedCapabilities: [] }));
    }
    const code = fixture.issueCode(authorization);
    const first = await exchange(code);
    const identity = await adapter.identify(first, 0);
    assert.ok(identity.permissions.length > 0);
    assert.equal(first.expiresAt === null, provider === 'notion');
    assert.equal(first.refreshExpiresAt, null);
    assert.ok(!JSON.stringify(first).includes('user-token-must-not-persist'));
    await assert.rejects(() => exchange(code), { code: 'RECONNECT_REQUIRED' });
    const rotated = await adapter.refresh(first);
    assert.notEqual(rotated.refreshToken, first.refreshToken);
    await assert.rejects(() => adapter.refresh(first), { code: 'RECONNECT_REQUIRED' });
    fixture.setIdentityMismatch(true);
    await assert.rejects(() => adapter.identify(rotated, 0), { code: 'RECONNECT_REQUIRED' });
    fixture.setIdentityMismatch(false);
    fixture.setOmitRefresh(true);
    await assert.rejects(() => exchange(), { code: 'RECONNECT_REQUIRED' });
    fixture.setOmitRefresh(false);
    if (provider === 'slack') {
      fixture.setUserToken(true);
      await assert.rejects(() => exchange(), { code: 'RECONNECT_REQUIRED' });
      fixture.setUserToken(false); fixture.setEnterprise(true);
      await assert.rejects(() => exchange(), { code: 'UNAVAILABLE' });
      fixture.setEnterprise(false); fixture.setScopes(['channels:read', 'admin']);
      const partial = await exchange();
      assert.deepEqual((await adapter.identify(partial, 0)).permissions, ['channels:read']);
      fixture.setScopes(['admin']);
      await assert.rejects(() => exchange(), { code: 'RECONNECT_REQUIRED' });
    }
    for (const [error, expected] of provider === 'notion' ? [['invalid_grant', 'RECONNECT_REQUIRED'], ['invalid_client', 'UNAVAILABLE']] :
      [['invalid_refresh_token', 'RECONNECT_REQUIRED'], ['bad_client_secret', 'UNAVAILABLE'], ['pkce_not_allowed', 'UNAVAILABLE'], ['internal_error', 'PROVIDER_ERROR']]) {
      fixture.setError(error!);
      const before = fixture.calls.length;
      await assert.rejects(() => adapter.refresh(rotated), { code: expected });
      assert.equal(fixture.calls.length, before + 1);
    }
    fixture.setError('');
    const before = fixture.calls.length;
    assert.equal(await adapter.revoke(rotated), provider === 'notion' ? 'revoked' : 'unsupported');
    assert.equal(fixture.calls.length, before + (provider === 'notion' ? 1 : 0));
    if (provider === 'notion') await assert.rejects(() => adapter.identify(rotated, 0), { code: 'RECONNECT_REQUIRED' });
    await assert.rejects(() => adapter.exchange({ code: 'fixture', verifier, callbackUri: 'https://evil.example/callback' }), { code: 'INVALID_INPUT' });
    assert.ok(!JSON.stringify(fixture.calls).includes(first.accessToken));
  } finally { await fixture.close(); }
});
