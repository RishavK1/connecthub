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
import { invocationService } from '../../apps/api/src/modules/usage/admission.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('Sheets SDK flow enforces account-bound writes, validates range/value dimensions before admission and meters actual calls only', async () => {
  const app = await createApplication(config);
  const sdk = new Client({ name: 'sheets-local-test', version: '0.1.0' });
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const owner = await provision(app.db, `test:sheets:${randomUUID()}`, 'Sheets test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture, app.linearFixture, app.slackFixture, app.calendarFixture, app.sheetsFixture);
    const account = await connections.connectFixture(owner, project, 'Sheets fixture', 'sheets');
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Sheets', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const invocations = invocationService(app.db, app.redis, connections);
    await sdk.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await sdk.listTools()).tools.length, 4);
    assert.equal((await sdk.callTool({ name: 'sheets_get_values', arguments: { spreadsheetId: 'fixture_spreadsheet_123', range: 'Sheet1!A1:B2' } })).isError, undefined);
    const write = { spreadsheetId: 'fixture_spreadsheet_123', range: 'Sheet1!A1:B2', values: [['=1+1', true]] };
    await assert.rejects(() => invocations.invoke(principal, 'sheets_update_values', write), { code: 'FORBIDDEN' });
    await policyService(app.db).update(owner, project, { toolkit: 'sheets', mode: 'direct',
      enabledTools: ['sheets_get_values', 'sheets_update_values', 'sheets_append_values'],
      writeTools: ['sheets_update_values', 'sheets_append_values'], confirmWriteRisk: true,
      acknowledgedAccounts: [{ toolkit: 'sheets', accountId: account.id }],
    });
    const before = app.sheetsFixture.calls.length;
    for (const range of ['Sheet1!A:A', 'Sheet1!A1:A1']) {
      await assert.rejects(() => invocations.invoke(principal, 'sheets_update_values', { ...write, range }), { code: 'INVALID_INPUT' });
    }
    assert.equal(app.sheetsFixture.calls.length, before);
    assert.equal((await app.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].admitted_count, 1);
    assert.equal((await sdk.callTool({ name: 'sheets_update_values', arguments: write })).isError, undefined);
    assert.equal((await sdk.callTool({ name: 'sheets_append_values', arguments: write })).isError, undefined);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1 AND toolkit_slug='sheets'", [owner.workspaceId])).rows[0].n, 3);
    await connections.disconnect(owner, project, account.id);
    assert.deepEqual((await sdk.listTools()).tools, []);
  } finally { await sdk.close(); await app.close(); }
});
