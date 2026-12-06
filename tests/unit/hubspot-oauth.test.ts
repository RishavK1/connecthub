import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { hubspotOAuthAdapter, hubspotOAuthScopes } from '../../packages/integrations/src/hubspot-oauth.ts';
import { startHubspotOAuthFixture } from '../../packages/test-fixtures/src/hubspot-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
test('HubSpot OAuth2026-09 HTTP: state/confidential exchange, introspected owner/scopes, refresh preservation/rotation, no retry and truthful unsupported revoke', async () => {
  const fixture = await startHubspotOAuthFixture('local');
  const callbackUri = 'https://api.example.test/v1/oauth/callback/hubspot';
  const adapter = hubspotOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri,
    boundary: { oauthHttp: () => boundedHttp({ base: fixture.origin, allowedHosts: [], token: '', oauthErrorResponses: true,
      fixture: { mode: 'local', exactOrigin: fixture.origin } }) } });
  const authorization = adapter.authorizationUrl({ state: randomBytes(32).toString('base64url'), challenge: randomBytes(32).toString('base64url'), callbackUri });
  const exchange = (code: string) => adapter.exchange({ code, verifier: randomBytes(32).toString('base64url'), callbackUri });
  try {
    assert.equal(new URL(authorization).origin, 'https://app.hubspot.com');
    assert.deepEqual(new URL(authorization).searchParams.get('scope')?.split(' '), [...hubspotOAuthScopes]);
    assert.equal(new URL(authorization).searchParams.get('client_secret'), null);
    assert.equal(new URL(authorization).searchParams.get('code_challenge'), null);
    const code = fixture.issueCode(authorization);
    const tokens = await exchange(code);
    assert.equal(tokens.refreshExpiresAt, null);
    assert.equal((await adapter.identify(tokens, 0)).reference, '123:456');
    await assert.rejects(() => exchange(code), { code: 'RECONNECT_REQUIRED' });
    const refreshed = await adapter.refresh(tokens);
    assert.equal(refreshed.refreshToken, tokens.refreshToken);
    fixture.setRotateRefresh(true);
    const rotated = await adapter.refresh(refreshed);
    assert.notEqual(rotated.refreshToken, refreshed.refreshToken);
    fixture.setActive(false);
    await assert.rejects(() => adapter.identify(rotated, 0), { code: 'RECONNECT_REQUIRED' });
    fixture.setActive(true); fixture.setClient('another-app');
    await assert.rejects(() => adapter.identify(rotated, 0), { code: 'RECONNECT_REQUIRED' });
    fixture.setClient('fixture-client'); fixture.setScopes(['oauth', 'crm.objects.contacts.read', 'unrelated.admin']);
    assert.deepEqual((await adapter.identify(rotated, 0)).permissions, ['crm.objects.contacts.read']);
    fixture.setScopes(['oauth']);
    await assert.rejects(() => adapter.identify(rotated, 0), { code: 'RECONNECT_REQUIRED' });
    fixture.setOmitRefresh(true);
    await assert.rejects(() => exchange(fixture.issueCode(authorization)), { code: 'RECONNECT_REQUIRED' });
    for (const [error, expected] of [['invalid_grant', 'RECONNECT_REQUIRED'], ['invalid_client', 'UNAVAILABLE'], ['server_error', 'PROVIDER_ERROR']] as const) {
      fixture.setError(error);
      const before = fixture.calls.length;
      await assert.rejects(() => adapter.refresh(rotated), { code: expected });
      assert.equal(fixture.calls.length, before + 1);
    }
    const before = fixture.calls.length;
    assert.equal(await adapter.revoke(rotated), 'unsupported');
    assert.equal(fixture.calls.length, before);
    assert.ok(!JSON.stringify(fixture.calls).includes(tokens.accessToken));
    await assert.rejects(() => adapter.exchange({ code: 'fixture', verifier: 'fixture', callbackUri: 'https://evil.example/callback' }), { code: 'INVALID_INPUT' });
  } finally { await fixture.close(); }
});
