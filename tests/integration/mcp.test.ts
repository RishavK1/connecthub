import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { issueLocalSession } from '../../apps/api/src/modules/identity/local.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { policyService } from '../../apps/api/src/modules/mcp/policy.ts';
import { invocationService, reserveQuota } from '../../apps/api/src/modules/usage/admission.ts';
import { transaction } from '../../packages/database/src/index.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Tests require local isolated Compose DB');

test('P1/P2 official MCP SDK initialize/list/read/write/discovery/key revocation and tenant/usage isolation', async () => {
  const application = await createApplication(config);
  await application.app.listen(0, '127.0.0.1');
  const address = application.app.getHttpServer().address();
  const url = new URL(`http://127.0.0.1:${address.port}/mcp`);
  const subject = `test:mcp:${randomUUID()}`;
  const alice = await provision(application.db, `${subject}:alice`, 'MCP test Alice');
  const bob = await provision(application.db, `${subject}:bob`, 'MCP test Bob');
  const project = (await application.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [alice.workspaceId])).rows[0].id as string;
  const keys = keyService(application.db);
  const connections = connectionService(config, application.db, application.fixture);
  const policy = policyService(application.db);
  const invocations = invocationService(application.db, application.redis, connections);
  const clients: Client[] = [];
  async function client(token: string) {
    const sdk = new Client({ name: 'connecthub-sdk-test', version: '0.1.0' });
    clients.push(sdk);
    await sdk.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
    return sdk;
  }
  try {
    const account = await connections.connectFixture(alice, project, 'GitHub HTTP fixture');
    const readKey = await keys.create(alice, project, { label: 'Read only', allowWrite: false, expiresInDays: 90 });
    const readClient = await client(readKey.key);
    assert.equal((await readClient.listTools()).tools.length, 4);
    const read = await readClient.callTool({ name: 'github_list_repositories', arguments: {} });
    assert.equal(read.isError, undefined);
    assert.ok(!JSON.stringify(read).includes(application.fixture.token));
    const before = (await application.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [alice.workspaceId])).rows[0].admitted_count;
    const readPrincipal = await keys.authenticate(readKey.key);
    await assert.rejects(() => invocations.invoke(readPrincipal, 'github_create_issue', { owner: 'fixture', repo: 'example', title: 'Denied' }), { code: 'FORBIDDEN' });
    assert.equal((await application.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [alice.workspaceId])).rows[0].admitted_count, before);
    await assert.rejects(() => keys.list(bob, project), { code: 'NOT_FOUND' });
    await assert.rejects(() => connections.disconnect(bob, project, account.id), { code: 'NOT_FOUND' });
    const allTools = ['github_list_repositories', 'github_get_repository', 'github_list_issues', 'github_get_issue', 'github_create_issue', 'github_add_issue_comment'];
    await assert.rejects(() => policy.update(alice, project, { mode: 'direct', enabledTools: allTools, writeTools: ['github_create_issue'] }), { code: 'FORBIDDEN' });
    await policy.update(alice, project, { mode: 'direct', enabledTools: allTools, writeTools: ['github_create_issue', 'github_add_issue_comment'], acknowledgedAccountId: account.id, confirmWriteRisk: true });
    assert.equal((await readClient.listTools()).tools.length, 4);
    const writeKey = await keys.create(alice, project, { label: 'Explicit writes', allowWrite: true, expiresInDays: 1 });
    const writeClient = await client(writeKey.key);
    assert.equal((await writeClient.listTools()).tools.length, 6);
    assert.equal((await writeClient.callTool({ name: 'github_create_issue', arguments: { owner: 'fixture', repo: 'example', title: 'Explicit fixture write' } })).isError, undefined);
    await policy.update(alice, project, { mode: 'discovery', enabledTools: allTools.slice(0, 4), writeTools: [] });
    assert.deepEqual((await readClient.listTools()).tools.map(tool => tool.name), ['search_tools', 'get_tool_schema', 'invoke_tool']);
    const denied = await readClient.callTool({ name: 'invoke_tool', arguments: { name: 'github_create_issue', args: { owner: 'fixture', repo: 'example', title: 'Denied' } } });
    assert.equal(denied.isError, true);
    const recursive = await readClient.callTool({ name: 'invoke_tool', arguments: { name: 'invoke_tool', args: {} } });
    assert.equal(recursive.isError, true);
    await keys.revoke(alice, project, readKey.id);
    await assert.rejects(() => readClient.listTools());
    assert.equal((await application.db.query('SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1', [bob.workspaceId])).rows[0].n, 0);
    const calls = await application.db.query('SELECT * FROM tool_calls WHERE workspace_id=$1', [alice.workspaceId]);
    assert.equal(calls.rows.length, 2);
    assert.ok(!JSON.stringify(calls.rows).includes('Explicit fixture write'));
    await connections.disconnect(alice, project, account.id);
    assert.equal((await writeClient.listTools()).tools.length, 3); // Discovery meta-tools remain; searches return empty.
    const remaining = await application.db.query('SELECT id FROM credentials WHERE workspace_id=$1', [alice.workspaceId]);
    assert.equal(remaining.rowCount, 0);
    const fakeSession = issueLocalSession('alice', config.LOCAL_SESSION_SECRET);
    await assert.rejects(() => keys.authenticate(fakeSession), { code: 'UNAUTHENTICATED' });
  } finally { for (const sdk of clients) await sdk.close(); await application.close(); }
});

test('atomic quota boundary admits exactly one of 50 concurrent reservations', async () => {
  const application = await createApplication(config);
  const owner = await provision(application.db, `test:quota:${randomUUID()}`, 'Quota test');
  try {
    await application.db.query("INSERT INTO usage_months(workspace_id,month_start,admitted_count) VALUES($1,date_trunc('month',now() AT TIME ZONE 'UTC')::date,999)", [owner.workspaceId]);
    const outcomes = await Promise.allSettled(Array.from({ length: 50 }, () => transaction(application.db, client => reserveQuota(client, owner.workspaceId, 1000))));
    assert.equal(outcomes.filter(outcome => outcome.status === 'fulfilled').length, 1);
    assert.equal((await application.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].admitted_count, 1000);
  } finally { await application.close(); }
});
