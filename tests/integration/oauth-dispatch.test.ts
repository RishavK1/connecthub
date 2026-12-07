import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { credentialVault, localKeyWrapper } from '../../apps/api/src/modules/vault/vault.ts';
import { providerOAuthService, type OAuthBinding } from '../../apps/api/src/modules/oauth/service.ts';
import { githubOAuthAdapter } from '../../packages/integrations/src/github-oauth.ts';
import { startGithubFixture } from '../../packages/test-fixtures/src/github.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { InstallationChoiceRequired } from '../../packages/integration-core/src/oauth.ts';

const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('OAuth HTTP callback to official MCP SDK dispatch: fixed redirect, encrypted token, expired-token refresh, same-account reconnect and truthful token revoke', async () => {
  const fixture = await startGithubFixture('local');
  const origin = 'https://api.example.test';
  const callbackUri = `${origin}/v1/oauth/callback/github`;
  const http = (token: string, basic = false) => boundedHttp({ base: fixture.origin, allowedHosts: [], token: basic ? '' : token,
    fixture: { mode: 'local', exactOrigin: fixture.origin },
    headers: basic ? { Authorization: `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}` } : {} });
  const real = githubOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri, boundary: { tokenHttp: http(''), apiHttp: http } });
  let denyProviderToken = false;
  let requireChoice = false;
  let missingInstallation = false;
  const binding: OAuthBinding = { adapter: { ...real, source: 'fixture', async identify(tokens, installationId) {
    if (requireChoice && installationId === 0) throw new InstallationChoiceRequired(missingInstallation ? [] : [{ id: 1, label: 'Synthetic organization' }]);
    return real.identify(tokens, installationId);
  } }, providerHttp: token => http(denyProviderToken ? 'fixture-rejected-access-token' : token) };
  // HTTPS canonical callback contract is exercised over a loopback test server,
  // not presented as TLS or real-provider verification.
  const app = await createApplication({ ...config, API_ORIGIN: origin }, { oauthBindings: [binding] });
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const service = providerOAuthService(app.db, app.redis, vault, { apiOrigin: origin, mode: 'local', bindings: [binding] });
  const client = new Client({ name: 'oauth-dispatch-fixture-test', version: '0.1.0' });
  try {
    assert.throws(() => providerOAuthService(app.db, app.redis, vault, { apiOrigin: origin, mode: 'production', bindings: [binding] }));
    assert.throws(() => providerOAuthService(app.db, app.redis, vault, { apiOrigin: origin, mode: 'local', bindings: [{ ...binding, adapter: real }] }));
    await app.app.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${app.app.getHttpServer().address().port}`;
    const owner = await provision(app.db, `test:oauth-dispatch:${randomUUID()}`, 'OAuth dispatch');
    const other = await provision(app.db, `test:oauth-dispatch-other:${randomUUID()}`, 'Other');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id as string;
    const complete = async (start: { authorizationUrl: string }) => {
      const url = new URL(start.authorizationUrl);
      const code = fixture.issueCode(url.searchParams.get('code_challenge')!, callbackUri);
      const path = `/v1/oauth/callback/github?${new URLSearchParams({ state: url.searchParams.get('state')!, code, iss: 'https://github.com/login/oauth' })}`;
      // Invalid issuer must fail before state consumption or provider exchange,
      // so the original valid transaction still completes afterward.
      for (const invalid of [path.replace('github.com%2Flogin%2Foauth', 'attacker.example%2Flogin%2Foauth'), `${path}&iss=https%3A%2F%2Fgithub.com%2Flogin%2Foauth`]) {
        const rejected = await fetch(base + invalid, { redirect: 'manual' });
        assert.equal(rejected.status, 400);
        assert.equal(rejected.headers.get('location'), null);
      }
      const response = await fetch(base + path, { redirect: 'manual' });
      assert.equal(response.status, 303);
      assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
      assert.ok(response.headers.get('location')!.startsWith(config.WEB_ORIGIN + '/app/connections?oauth='));
      assert.ok(!response.headers.get('location')!.includes(code));
      return path;
    };
    requireChoice = true;
    missingInstallation = true;
    const firstInstall = new URL((await service.start(owner, project, 'github', 0)).authorizationUrl);
    const firstCode = fixture.issueCode(firstInstall.searchParams.get('code_challenge')!, callbackUri);
    assert.equal((await service.complete('github', { state: firstInstall.searchParams.get('state')!, code: firstCode })).outcome, 'choose_installation');
    assert.deepEqual(await service.installationChoices(owner, project), { items: [], pending: true });
    assert.equal((await app.db.query('SELECT id FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rowCount, 0);
    missingInstallation = false;
    const choosing = new URL((await service.start(owner, project, 'github', 0)).authorizationUrl);
    const selectionCode = fixture.issueCode(choosing.searchParams.get('code_challenge')!, callbackUri);
    const selectionResponse = await fetch(`${base}/v1/oauth/callback/github?${new URLSearchParams({ state: choosing.searchParams.get('state')!, code: selectionCode })}`, { redirect: 'manual' });
    assert.equal(selectionResponse.status, 303);
    assert.equal(selectionResponse.headers.get('location'), `${config.WEB_ORIGIN}/app/apps/github?oauth=choose_installation`);
    assert.deepEqual((await service.installationChoices(owner, project)).items, [{ id: 1, label: 'Synthetic organization' }]);
    const metadata = await app.redis.get(`github:choices:${owner.workspaceId}:${owner.userId}:${project}`);
    assert.ok(metadata && !/accessToken|refreshToken|ghu_|ghr_/.test(metadata));
    assert.ok(await app.redis.ttl(`github:choices:${owner.workspaceId}:${owner.userId}:${project}`) > 0);
    await assert.rejects(() => service.installationChoices(other, project), { code: 'NOT_FOUND' });
    await assert.rejects(() => service.selectInstallation(owner, project, 99), { code: 'INVALID_INPUT' });
    const selected = await service.selectInstallation(owner, project, 1);
    assert.equal((await service.installationChoices(owner, project)).pending, false);
    await assert.rejects(() => service.selectInstallation(owner, project, 1), { code: 'INVALID_INPUT' });
    requireChoice = false;
    const path = await complete(selected);
    assert.equal((await fetch(base + path)).status, 400);
    const account = (await app.db.query('SELECT id,credential_id FROM connected_accounts WHERE workspace_id=$1', [owner.workspaceId])).rows[0];
    await assert.rejects(() => service.reconnect(other, project, account.id), { code: 'NOT_FOUND' });
    const key = await keyService(app.db).create(owner, project, { label: 'OAuth MCP fixture', allowWrite: false, expiresInDays: 1 });
    await client.connect(new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await client.listTools()).tools.length, 4);
    assert.equal((await client.callTool({ name: 'github_list_repositories', arguments: {} })).isError, undefined);
    const row = (await app.db.query('SELECT * FROM credentials WHERE id=$1', [account.credential_id])).rows[0];
    const context = { credentialId: row.id, workspaceId: owner.workspaceId, projectId: project, provider: 'github', schemaVersion: 1 };
    const plain = await vault.decrypt(row, context) as Record<string, unknown>;
    const envelope = await vault.encrypt({ ...plain, expiresAt: Date.now() - 1000 }, context);
    await app.db.query('UPDATE credentials SET ciphertext=$1,nonce=$2,tag=$3,wrapped_dek=$4,version=version+1 WHERE id=$5',
      [envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, row.id]);
    await app.db.query("UPDATE connected_accounts SET expires_at=now()-interval '1 second' WHERE id=$1", [account.id]);
    // Token expiry is refreshable; it must not hide every tool before dispatch
    // gets an opportunity to refresh the credential.
    assert.equal((await client.listTools()).tools.length, 4);
    const before = fixture.calls.filter(call => call.path === '/login/oauth/access_token').length;
    assert.equal((await client.callTool({ name: 'github_list_repositories', arguments: {} })).isError, undefined);
    assert.equal(fixture.calls.filter(call => call.path === '/login/oauth/access_token').length, before + 1);
    await complete(await service.reconnect(owner, project, account.id));
    assert.equal((await client.callTool({ name: 'github_list_repositories', arguments: {} })).isError, undefined);
    denyProviderToken = true; // Provider rejects both original and rotated token.
    const beforeRejected = fixture.calls.filter(call => call.path === '/login/oauth/access_token').length;
    assert.equal((await client.callTool({ name: 'github_list_repositories', arguments: {} })).isError, true);
    assert.equal(fixture.calls.filter(call => call.path === '/login/oauth/access_token').length, beforeRejected + 1);
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'needs_reauth');
    assert.equal((await client.listTools()).tools.length, 0);
    const disconnected = await service.disconnect(owner, project, account.id);
    assert.equal(disconnected?.upstreamRevocation, 'revoked');
    const afterDisconnect = fixture.calls.length;
    assert.equal((await service.disconnect(owner, project, account.id))?.upstreamRevocation, 'not_retried');
    assert.equal(fixture.calls.length, afterDisconnect);
    assert.equal((await client.listTools()).tools.length, 0);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
    assert.equal((await app.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].admitted_count, 4);
  } finally { await client.close(); await app.close(); await fixture.close(); }
});

test('OAuth callback/start routes fail closed without bindings or authentication and never redirect to caller URLs', async () => {
  const app = await createApplication(config);
  try {
    await app.app.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${app.app.getHttpServer().address().port}`;
    const state = 'a'.repeat(43);
    for (const suffix of ['&redirect_uri=https://evil.example', '&state=duplicate', '&code=second', '&iss=https://attacker.example', '&iss=https://github.com/login/oauth/']) {
      const response = await fetch(`${base}/v1/oauth/callback/github?state=${state}&code=fixture${suffix}`, { redirect: 'manual' });
      assert.equal(response.status, 400);
      assert.equal(response.headers.get('location'), null);
    }
    assert.equal((await fetch(`${base}/v1/oauth/callback/github?state=${state}&code=fixture`, { redirect: 'manual' })).status, 503);
    const denied = await fetch(`${base}/v1/projects/${randomUUID()}/connections/github/oauth/start`,
      { method: 'POST', headers: { Origin: config.WEB_ORIGIN, 'Content-Type': 'application/json' }, body: '{"installationId":1}' });
    assert.equal(denied.status, 401);
  } finally { await app.close(); }
});
