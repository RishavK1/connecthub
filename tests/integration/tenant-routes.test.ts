import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { identityService } from '../../apps/api/src/modules/identity/service.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('project management HTTP route matrix denies real foreign IDs despite forged owner headers and body fields', async () => {
  const app = await createApplication(config);
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const base = `http://127.0.0.1:${address.port}`;
    const owner = await provision(app.db, `test:route-owner:${randomUUID()}`, 'Route isolation owner');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const account = await connectionService(config, app.db, app.fixture).connectFixture(owner, project, 'Foreign fixture');
    const key = await keyService(app.db).create(owner, project, { label: 'Foreign key', allowWrite: false, expiresInDays: 1 });
    const session = await identityService(config, app.db, app.redis).demoSignIn('bob');
    const prefix = `/v1/projects/${project}`;
    const matrix: { method: string; path: string; body?: object }[] = [
      { method: 'GET', path: `${prefix}/connections` },
      { method: 'GET', path: `${prefix}/tool-policy` },
      { method: 'GET', path: `${prefix}/mcp-keys` },
      { method: 'PATCH', path: prefix, body: { name: 'Stolen name' } },
      { method: 'DELETE', path: prefix, body: { confirmation: 'ARCHIVE PROJECT' } },
      { method: 'POST', path: `${prefix}/local/github-fixture`, body: { label: 'Stolen connection' } },
      { method: 'PUT', path: `${prefix}/defaults/github`, body: { accountId: account.id } },
      { method: 'PUT', path: `${prefix}/tool-policy`, body: { mode: 'direct', enabledTools: [], writeTools: [] } },
      { method: 'DELETE', path: `${prefix}/connections/${account.id}`, body: { confirmation: 'DISCONNECT' } },
      { method: 'POST', path: `${prefix}/connections/${account.id}/reconnect`, body: { confirmation: 'RECONNECT FIXTURE' } },
      { method: 'POST', path: `${prefix}/mcp-keys`, body: { label: 'Stolen key', expiresInDays: 1, allowWrite: false } },
      { method: 'DELETE', path: `${prefix}/mcp-keys/${key.id}`, body: { confirmation: 'REVOKE KEY' } },
      { method: 'GET', path: `/v1/usage?project=${project}&days=7` },
    ];
    const before = app.fixture.calls.length;
    for (const entry of matrix) {
      const response = await fetch(base + entry.path, {
        method: entry.method,
        headers: { Origin: config.WEB_ORIGIN, Authorization: `Bearer ${session.token}`, 'Content-Type': 'application/json',
          'X-Workspace-ID': owner.workspaceId, 'X-User-ID': owner.userId, 'X-Project-ID': project },
        ...(entry.body ? { body: JSON.stringify(entry.body) } : {}),
      });
      assert.equal(response.status, 404, `${entry.method} ${entry.path}`);
      const result = await response.text();
      assert.ok(!result.includes(account.label) && !result.includes(key.key) && !result.includes(app.fixture.token));
    }
    assert.equal(app.fixture.calls.length, before);
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'active');
    assert.equal((await app.db.query('SELECT revoked_at FROM mcp_api_keys WHERE id=$1', [key.id])).rows[0].revoked_at, null);
    const forged = await fetch(base + '/v1/workspace', {
      method: 'PATCH', headers: { Origin: config.WEB_ORIGIN, Authorization: `Bearer ${session.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Forged tenant selection', workspaceId: owner.workspaceId, userId: owner.userId }),
    });
    assert.equal(forged.status, 400);
  } finally { await app.close(); }
});
