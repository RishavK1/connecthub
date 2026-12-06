import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { policyService } from '../../apps/api/src/modules/mcp/policy.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { invocationService } from '../../apps/api/src/modules/usage/admission.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');

test('selected-account disconnect clears write consent; reconnection never inherits it; nonselected disconnect preserves selection', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:account-consent:${randomUUID()}`, 'Account consent test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture, app.notionFixture, app.linearFixture, app.slackFixture);
    const policy = policyService(app.db);
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Write consent regression', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const first = await connections.connectFixture(owner, project, 'Selected');
    const second = await connections.connectFixture(owner, project, 'Not selected');
    await policy.update(owner, project, {
      toolkit: 'github', mode: 'direct', enabledTools: ['github_list_repositories', 'github_create_issue'], writeTools: ['github_create_issue'],
      confirmWriteRisk: true, acknowledgedAccounts: [{ toolkit: 'github', accountId: first.id }],
    });
    assert.ok((await policy.visible(principal)).some(tool => tool.risk === 'write'));
    await connections.disconnect(owner, project, second.id);
    assert.ok((await policy.visible(principal)).some(tool => tool.risk === 'write'));
    await connections.disconnect(owner, project, first.id);
    const afterDisconnect = await policy.get(owner, project);
    assert.ok(afterDisconnect.policies.filter(row => row.risk === 'write').every(row => !row.write_enabled && !row.enabled));
    const third = await connections.connectFixture(owner, project, 'New consent required');
    assert.notEqual(third.id, first.id);
    assert.ok((await policy.visible(principal)).every(tool => tool.risk === 'read'));
    const before = app.fixture.calls.length;
    await assert.rejects(() => invocationService(app.db, app.redis, connections).invoke(principal, 'github_create_issue', {
      owner: 'fixture', repo: 'example', title: 'Must not reach provider',
    }), { code: 'FORBIDDEN' });
    assert.equal(app.fixture.calls.length, before);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
    await connections.disconnect(owner, project, first.id); // Idempotent repeat cannot affect a new default.
    assert.equal((await policy.get(owner, project)).defaults[0].connected_account_id, third.id);
  } finally { await app.close(); }
});
