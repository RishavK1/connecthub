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
test('Slack MCP fixture meters authorized calls, requires account-bound writes and lists no tools after disconnect', async () => {
  const app = await createApplication(config);
  const sdk = new Client({ name: 'slack-fixture-test', version: '0.1.0' });
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const owner = await provision(app.db, `test:slack:${randomUUID()}`, 'Slack test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture, app.linearFixture, app.slackFixture);
    const account = await connections.connectFixture(owner, project, 'Slack fixture', 'slack');
    const key = await keyService(app.db).create(owner, project, { label: 'Slack tools', expiresInDays: 1, allowWrite: true });
    await sdk.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await sdk.listTools()).tools.length, 4);
    assert.equal((await sdk.callTool({ name: 'slack_list_channels', arguments: {} })).isError, undefined);
    const policies = policyService(app.db);
    await assert.rejects(() => policies.update(owner, project, {
      toolkit: 'slack', mode: 'direct', enabledTools: ['slack_send_message'], writeTools: ['slack_send_message'], confirmWriteRisk: true,
      acknowledgedAccounts: [{ toolkit: 'slack', accountId: randomUUID() }],
    }), { code: 'FORBIDDEN' });
    await policies.update(owner, project, {
      toolkit: 'slack', mode: 'direct', enabledTools: ['slack_list_channels', 'slack_send_message'], writeTools: ['slack_send_message'], confirmWriteRisk: true,
      acknowledgedAccounts: [{ toolkit: 'slack', accountId: account.id }],
    });
    assert.equal((await sdk.callTool({ name: 'slack_send_message', arguments: { channelId: 'C012AB3CD', text: 'Local fixture only.' } })).isError, undefined);
    const callsBefore = app.slackFixture.calls.length;
    app.slackFixture.setSlackError('not_allowed_token_type');
    const denied = await sdk.callTool({ name: 'slack_list_channels', arguments: {} });
    assert.equal(denied.isError, true);
    assert.match(JSON.stringify(denied), /PERMISSION_REQUIRED/);
    assert.equal(app.slackFixture.calls.length, callsBefore + 1);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1 AND toolkit_slug='slack'", [owner.workspaceId])).rows[0].n, 3);
    await connections.disconnect(owner, project, account.id);
    assert.deepEqual((await sdk.listTools()).tools, []);
  } finally { await sdk.close(); await app.close(); }
});
