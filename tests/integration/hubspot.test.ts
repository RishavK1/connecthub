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
test('HubSpot SDK local onboarding: body introspection, selected-account consent, property allowlist and quota-safe empty patch denial', async () => {
  const app = await createApplication(config);
  const sdk = new Client({ name: 'hubspot-local-test', version: '0.1.0' });
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const owner = await provision(app.db, `test:hubspot:${randomUUID()}`, 'HubSpot test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture, app.linearFixture, app.slackFixture, app.calendarFixture, app.sheetsFixture, app.gmailFixture, app.hubspotFixture);
    const account = await connections.connectFixture(owner, project, 'HubSpot fixture', 'hubspot');
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'HubSpot', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const invoke = invocationService(app.db, app.redis, connections);
    await sdk.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await sdk.listTools()).tools.length, 4);
    assert.equal((await sdk.callTool({ name: 'hubspot_list_contacts', arguments: {} })).isError, undefined);
    await policyService(app.db).update(owner, project, { toolkit: 'hubspot', mode: 'direct',
      enabledTools: ['hubspot_create_contact', 'hubspot_update_contact'], writeTools: ['hubspot_create_contact', 'hubspot_update_contact'],
      confirmWriteRisk: true, acknowledgedAccounts: [{ toolkit: 'hubspot', accountId: account.id }],
    });
    const before = app.hubspotFixture.calls.length;
    await assert.rejects(() => invoke.invoke(principal, 'hubspot_update_contact', { contactId: '101' }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => invoke.invoke(principal, 'hubspot_create_contact', { email: 'fixture@example.test', lifecyclestage: 'customer' }), { code: 'INVALID_INPUT' });
    assert.equal(app.hubspotFixture.calls.length, before);
    assert.equal((await app.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].admitted_count, 1);
    assert.equal((await sdk.callTool({ name: 'hubspot_create_contact', arguments: { email: 'fixture@example.test' } })).isError, undefined);
    assert.equal((await sdk.callTool({ name: 'hubspot_update_contact', arguments: { contactId: '101', firstname: 'Reviewed' } })).isError, undefined);
    await connections.disconnect(owner, project, account.id);
    assert.deepEqual((await sdk.listTools()).tools, []);
  } finally { await sdk.close(); await app.close(); }
});
