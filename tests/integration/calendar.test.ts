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
test('Calendar SDK read/write requires explicit account consent; invalid cross-field input never consumes quota; stale etag fails without retry', async () => {
  const app = await createApplication(config);
  const sdk = new Client({ name: 'calendar-local-test', version: '0.1.0' });
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const owner = await provision(app.db, `test:calendar:${randomUUID()}`, 'Calendar test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture, app.linearFixture, app.slackFixture, app.calendarFixture);
    const account = await connections.connectFixture(owner, project, 'Calendar fixture', 'calendar');
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Calendar', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const invoke = invocationService(app.db, app.redis, connections);
    await sdk.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await sdk.listTools()).tools.length, 4);
    assert.equal((await sdk.callTool({ name: 'calendar_get_event', arguments: { calendarId: 'primary', eventId: 'abc123def' } })).isError, undefined);
    await policyService(app.db).update(owner, project, { toolkit: 'calendar', mode: 'direct',
      enabledTools: ['calendar_get_event', 'calendar_create_event', 'calendar_update_event', 'calendar_get_freebusy'],
      writeTools: ['calendar_create_event', 'calendar_update_event'], confirmWriteRisk: true,
      acknowledgedAccounts: [{ toolkit: 'calendar', accountId: account.id }],
    });
    const before = app.calendarFixture.calls.length;
    const quota = async () => (await app.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].admitted_count;
    const originalQuota = await quota();
    await assert.rejects(() => invoke.invoke(principal, 'calendar_create_event', {
      calendarId: 'primary', summary: 'Invalid range', start: '2026-12-10T11:00:00Z', end: '2026-12-10T10:00:00Z',
    }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => invoke.invoke(principal, 'calendar_update_event', {
      calendarId: 'primary', eventId: 'abc123def', etag: '"fixture-v1"',
    }), { code: 'INVALID_INPUT' });
    assert.equal(await quota(), originalQuota);
    assert.equal(app.calendarFixture.calls.length, before);
    const edit = { calendarId: 'primary', eventId: 'abc123def', etag: '"fixture-v1"', summary: 'Explicit fixture edit' };
    assert.equal((await sdk.callTool({ name: 'calendar_update_event', arguments: edit })).isError, undefined);
    const beforeConflict = app.calendarFixture.calls.length;
    const stale = await sdk.callTool({ name: 'calendar_update_event', arguments: edit });
    assert.equal(stale.isError, true);
    assert.match(JSON.stringify(stale), /CONFLICT/);
    assert.equal(app.calendarFixture.calls.length, beforeConflict + 1);
    assert.equal(await quota(), originalQuota + 2);
    await connections.disconnect(owner, project, account.id);
    assert.deepEqual((await sdk.listTools()).tools, []);
  } finally { await sdk.close(); await app.close(); }
});
