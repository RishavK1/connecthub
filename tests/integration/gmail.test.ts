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
test('Gmail fixture SDK: draft opt-in never authorizes send; sender is server-bound; invalid MIME inputs unmetered; ambiguous send not retried', async () => {
  const app = await createApplication(config);
  const sdk = new Client({ name: 'gmail-local-test', version: '0.1.0' });
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const owner = await provision(app.db, `test:gmail:${randomUUID()}`, 'Gmail test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture, app.linearFixture, app.slackFixture, app.calendarFixture, app.sheetsFixture, app.gmailFixture);
    const account = await connections.connectFixture(owner, project, 'Gmail fixture', 'gmail');
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Gmail', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const invocations = invocationService(app.db, app.redis, connections);
    const policy = policyService(app.db);
    await sdk.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${address.port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
    assert.equal((await sdk.listTools()).tools.length, 4);
    const mail = { to: ['recipient@example.test'], subject: 'Fixture mail', text: 'Do not retain this message body.' };
    await policy.update(owner, project, { toolkit: 'gmail', mode: 'direct',
      enabledTools: ['gmail_get_message', 'gmail_create_draft'], writeTools: ['gmail_create_draft'],
      confirmWriteRisk: true, acknowledgedAccounts: [{ toolkit: 'gmail', accountId: account.id }],
    });
    assert.equal((await sdk.listTools()).tools.length, 2);
    const before = app.gmailFixture.calls.length;
    await assert.rejects(() => invocations.invoke(principal, 'gmail_send_message', mail), { code: 'FORBIDDEN' });
    await assert.rejects(() => invocations.invoke(principal, 'gmail_create_draft', { ...mail, subject: 'x\r\nBcc: victim@example.test' }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => invocations.invoke(principal, 'gmail_create_draft', { ...mail, from: 'forged@example.test' }), { code: 'INVALID_INPUT' });
    assert.equal(app.gmailFixture.calls.length, before);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
    assert.equal((await sdk.callTool({ name: 'gmail_create_draft', arguments: mail })).isError, undefined);
    assert.equal(app.gmailFixture.calls.at(-1)?.path, '/gmail/v1/users/me/drafts');
    assert.ok(app.gmailFixture.calls.at(-1)?.mime?.startsWith('From: sender@example.test\r\n'));
    await policy.update(owner, project, { toolkit: 'gmail', mode: 'direct',
      enabledTools: ['gmail_send_message'], writeTools: ['gmail_send_message'],
      confirmWriteRisk: true, acknowledgedAccounts: [{ toolkit: 'gmail', accountId: account.id }],
    });
    const beforeSend = app.gmailFixture.calls.length;
    app.gmailFixture.setFailure(503);
    assert.equal((await sdk.callTool({ name: 'gmail_send_message', arguments: mail })).isError, true);
    assert.equal(app.gmailFixture.calls.length, beforeSend + 1);
    const calls = (await app.db.query('SELECT * FROM tool_calls WHERE workspace_id=$1 ORDER BY started_at', [owner.workspaceId])).rows;
    assert.deepEqual(calls.map(call => call.status), ['success', 'unknown']);
    assert.ok(!JSON.stringify(calls).includes(mail.text));
    assert.equal((await app.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].admitted_count, 2);
    await connections.disconnect(owner, project, account.id);
    assert.deepEqual((await sdk.listTools()).tools, []);
  } finally { await sdk.close(); await app.close(); }
});
