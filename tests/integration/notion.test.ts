import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { policyService } from '../../apps/api/src/modules/mcp/policy.ts';
import { notionFixtureId } from '../../packages/test-fixtures/src/notion.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('Notion connects independently, MCP policies preserve GitHub and writes target only acknowledged Notion account', async () => {
  const app = await createApplication(config);
  const client = new Client({ name: 'notion-fixture-client', version: '0.1.0' });
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const owner = await provision(app.db, `test:notion:${randomUUID()}`, 'Notion test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture);
    const github = await connections.connectFixture(owner, project, 'GitHub');
    const notion = await connections.connectFixture(owner, project, 'Notion', 'notion');
    const policies = policyService(app.db);
    const key = await keyService(app.db).create(owner, project, { label: 'Explicit tool key', expiresInDays: 1, allowWrite: true });
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await client.listTools()).tools.length, 8);
    assert.equal((await client.callTool({ name: 'notion_search', arguments: { query: 'fixture', limit: 20 } })).isError, undefined);
    await assert.rejects(() => policies.update(owner, project, {
      toolkit: 'notion', mode: 'direct', enabledTools: ['notion_create_page'], writeTools: ['notion_create_page'], confirmWriteRisk: true,
      acknowledgedAccounts: [{ toolkit: 'notion', accountId: github.id }],
    }), { code: 'FORBIDDEN' });
    await policies.update(owner, project, {
      toolkit: 'notion', mode: 'direct', enabledTools: ['notion_search', 'notion_create_page'], writeTools: ['notion_create_page'], confirmWriteRisk: true,
      acknowledgedAccounts: [{ toolkit: 'notion', accountId: notion.id }],
    });
    const tools = (await client.listTools()).tools;
    assert.equal(tools.filter(tool => tool.name.startsWith('github_')).length, 4);
    assert.equal(tools.filter(tool => tool.name.startsWith('notion_')).length, 2);
    assert.equal((await client.callTool({ name: 'notion_create_page', arguments: { parentPageId: notionFixtureId, title: 'Fixture-only explicit write' } })).isError, undefined);
    await connections.disconnect(owner, project, notion.id);
    assert.equal((await client.listTools()).tools.length, 4);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1 AND toolkit_slug='notion'", [owner.workspaceId])).rows[0].n, 2);
  } finally { await client.close(); await app.close(); }
});
