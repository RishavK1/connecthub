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
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('Linear MCP fixture read/write uses selected account, specific write scopes and separate metering', async () => {
  const app = await createApplication(config);
  const sdk = new Client({ name: 'linear-fixture-test', version: '0.1.0' });
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const owner = await provision(app.db, `test:linear:${randomUUID()}`, 'Linear test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture, app.linearFixture);
    const account = await connections.connectFixture(owner, project, 'Linear fixture', 'linear');
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Linear only', expiresInDays: 1, allowWrite: true, allowedToolIds: ['linear_list_teams', 'linear_create_issue'] });
    await sdk.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await sdk.listTools()).tools.length, 1);
    assert.equal((await sdk.callTool({ name: 'linear_list_teams', arguments: {} })).isError, undefined);
    await policyService(app.db).update(owner, project, { toolkit: 'linear', mode: 'direct', enabledTools: ['linear_list_teams', 'linear_create_issue'], writeTools: ['linear_create_issue'], confirmWriteRisk: true, acknowledgedAccounts: [{ toolkit: 'linear', accountId: account.id }] });
    assert.equal((await sdk.listTools()).tools.length, 2);
    assert.equal((await sdk.callTool({ name: 'linear_create_issue', arguments: { teamId: '12345678-1234-4234-8234-123456789abc', title: 'Fixture-only issue' } })).isError, undefined);
    const data = await app.db.query("SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1 AND toolkit_slug='linear'", [owner.workspaceId]);
    assert.equal(data.rows[0].n, 2);
    await connections.disconnect(owner, project, account.id);
    assert.equal((await sdk.listTools()).tools.length, 0);
  } finally { await sdk.close(); await app.close(); }
});
