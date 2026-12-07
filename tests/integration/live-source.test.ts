import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { credentialVault, localKeyWrapper } from '../../apps/api/src/modules/vault/vault.ts';
import { providerOAuthService } from '../../apps/api/src/modules/oauth/service.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { invocationService } from '../../apps/api/src/modules/usage/admission.ts';
import { policyService } from '../../apps/api/src/modules/mcp/policy.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { mcpGateway } from '../../apps/api/src/modules/mcp/gateway.ts';
import { readBody } from '../../apps/api/src/http/input.ts';
import { githubOAuthAdapter } from '../../packages/integrations/src/github-oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { startGithubFixture } from '../../packages/test-fixtures/src/github.ts';
import { registryService } from '../../apps/api/src/modules/registry/service.ts';
import { implementedTools } from '../../packages/integrations/src/registry.ts';

const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');

test('live-source OAuth to MCP dispatch is isolated from fixtures and never falls back to synthetic credentials', async () => {
  // Every transport remains local. This tests production-source composition,
  // not GitHub authorization, remote TLS, AWS KMS or real Clerk sign-in.
  const app = await createApplication(config);
  const provider = await startGithubFixture('local');
  const origin = 'https://api.example.test';
  const callbackUri = `${origin}/v1/oauth/callback/github`;
  const http = (token: string, basic = false) => boundedHttp({ base: provider.origin, allowedHosts: [], token: basic ? '' : token,
    headers: basic ? { Authorization: `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}` } : {},
    fixture: { mode: 'local', exactOrigin: provider.origin } });
  const adapter = githubOAuthAdapter({ clientId: 'fixture-client', clientSecret: 'fixture-secret', callbackUri,
    boundary: { tokenHttp: http(''), apiHttp: http } });
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  const oauth = providerOAuthService(app.db, app.redis, vault, { mode: 'live-test', apiOrigin: origin,
    bindings: [{ adapter, providerHttp: token => http(token) }] });
  const liveConfig = { ...config, APP_MODE: 'live-test' as const, API_ORIGIN: origin };
  const connections = connectionService(liveConfig, app.db, undefined, undefined, undefined, undefined, undefined, undefined, undefined, undefined, oauth, vault);
  const keys = keyService(app.db);
  const policies = policyService(app.db, 'live');
  const invocations = invocationService(app.db, app.redis, connections, 'live');
  const gateway = mcpGateway(app.db, keys, policies, invocations);
  const server = createServer((req, res) => { void (async () => {
    try { await gateway(req, res, req.method === 'POST' ? await readBody(req) : undefined); }
    catch { if (!res.headersSent) { res.statusCode = 401; res.end(); } else res.destroy(); }
  })(); });
  let client: Client | undefined;
  try {
    const owner = await provision(app.db, `test:live-source:${randomUUID()}`, 'Synthetic live-source test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [owner.workspaceId])).rows[0].id;
    const localConnections = connectionService(config, app.db, app.fixture);
    const fixtureAccount = await localConnections.connectFixture(owner, project, 'Synthetic static fixture');
    const registry = registryService(app.db, { source: 'live', oauthProviders: ['github'] });
    assert.equal((await registry.detail('github')).oauthAvailable, true);
    assert.equal((await registry.detail('notion')).oauthAvailable, false);
    assert.equal((await registry.list(owner, { connected: 'true' })).items.length, 0);
    const key = await keys.create(owner, project, { label: 'Source isolation test', allowWrite: false, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const calls = provider.calls.length;
    assert.equal((await policies.visible(principal)).length, 0);
    await assert.rejects(() => invocations.invoke(principal, 'github_list_repositories', {}), { code: 'FORBIDDEN' });
    assert.equal(provider.calls.length, calls);
    await assert.rejects(() => connections.connectFixture(owner, project, 'Must reject'), { code: 'NOT_FOUND' });
    await assert.rejects(() => connections.reconnectFixture(owner, project, fixtureAccount.id), { code: 'NOT_FOUND' });
    await assert.rejects(() => connections.setDefault(owner, project, fixtureAccount.id), { code: 'NOT_FOUND' });
    await assert.rejects(() => connections.providerContext(owner, project, fixtureAccount.id, randomUUID()), { code: 'RECONNECT_REQUIRED' });
    await assert.rejects(() => connections.disconnect(owner, project, fixtureAccount.id), { code: 'NOT_FOUND' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [fixtureAccount.id])).rows[0].status, 'active');

    const start = await oauth.start(owner, project, 'github', 1);
    const url = new URL(start.authorizationUrl);
    const code = provider.issueCode(url.searchParams.get('code_challenge')!, callbackUri);
    await oauth.complete('github', { state: url.searchParams.get('state')!, code });
    const account = (await app.db.query("SELECT id,credential_id FROM connected_accounts WHERE workspace_id=$1 AND source='live'", [owner.workspaceId])).rows[0];
    await connections.setDefault(owner, project, account.id, 'github');
    assert.equal((await registry.list(owner, { connected: 'true' })).items[0]?.slug, 'github');
    assert.equal((await policies.visible(principal)).length, 4);
    const githubTools = implementedTools.filter(tool => tool.toolkit === 'github');
    await policies.update(owner, project, { mode: 'direct', toolkit: 'github', enabledTools: githubTools.map(tool => tool.slug),
      writeTools: githubTools.filter(tool => tool.risk === 'write').map(tool => tool.slug), confirmWriteRisk: true, acknowledgedAccountId: account.id });
    const restrictedPolicies = policyService(app.db, 'live', true);
    assert.equal((await restrictedPolicies.visible({ ...principal, allowWrite: true })).length, 4);
    await assert.rejects(() => restrictedPolicies.update(owner, project, { mode: 'direct', enabledTools: ['github_create_issue'], writeTools: ['github_create_issue'] }), { code: 'FORBIDDEN' });
    const beforeRestrictedCalls = provider.calls.length;
    const restrictedInvocations = invocationService(app.db, app.redis, connections, 'live', true);
    await assert.rejects(() => restrictedInvocations.invoke(principal, 'github_create_issue', { owner: 'fixture', repo: 'example', title: 'Must not execute' }), { code: 'FORBIDDEN' });
    await assert.rejects(() => restrictedInvocations.invoke(principal, 'notion_search', {}), { code: 'FORBIDDEN' });
    assert.equal(provider.calls.length, beforeRestrictedCalls);
    const restrictedKeys = keyService(app.db, true);
    await assert.rejects(() => restrictedKeys.create(owner, project, { label: 'Must reject', allowWrite: true, expiresInDays: 1 }), { code: 'FORBIDDEN' });
    const readKey = await restrictedKeys.create(owner, project, { label: 'Scoped development', allowWrite: false, expiresInDays: 1 });
    const readPrincipal = await restrictedKeys.authenticate(readKey.key);
    assert.equal(readPrincipal.allowedToolIds?.length, 4);
    assert.ok(readPrincipal.allowedToolIds?.every(slug => githubTools.some(tool => tool.slug === slug && tool.risk === 'read')));
    await restrictedKeys.revoke(owner, project, readKey.id);
    await policies.update(owner, project, { mode: 'direct', enabledTools: githubTools.filter(tool => tool.risk === 'read').map(tool => tool.slug), writeTools: [] });
    assert.equal((await policyService(app.db, 'fixture').visible(principal)).length, 0);
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    assert.ok(address && typeof address !== 'string');
    client = new Client({ name: 'live-source-synthetic-sdk', version: '0.1.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await client.listTools()).tools.length, 4);
    assert.equal((await client.callTool({ name: 'github_list_repositories', arguments: {} })).isError, undefined);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 1);
    const disconnected = await connections.disconnect(owner, project, account.id);
    assert.equal(disconnected.upstreamRevocation, 'revoked');
    assert.equal((await app.db.query('SELECT id FROM credentials WHERE id=$1', [account.credential_id])).rowCount, 0);
    assert.equal((await client.listTools()).tools.length, 0);
  } finally {
    await client?.close();
    if (server.listening) await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await provider.close();
    await app.close();
  }
});
