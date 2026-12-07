import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { AppError } from '../../packages/contracts/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { identityService } from '../../apps/api/src/modules/identity/service.ts';
import { usageService } from '../../apps/api/src/modules/usage/service.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local') throw new Error('Local fixtures required');

test('GitHub health checks verify identity without tool usage, deny foreign/revoked accounts and never invalidate newer credentials or mark outages as revocation', async () => {
  const app = await createApplication(config);
  const service = connectionService(config, app.db, app.fixture);
  try {
    const owner = await provision(app.db, `test:health:${randomUUID()}`, 'Health');
    const other = await provision(app.db, `test:health:${randomUUID()}`, 'Other');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const account = await service.connectFixture(owner, project, 'Health fixture');
    const before = app.fixture.calls.length;
    assert.equal((await service.checkGithub(owner, project, account.id)).status, 'active');
    assert.ok(app.fixture.calls.length > before);
    assert.equal((await app.db.query('SELECT last_used_at FROM connected_accounts WHERE id=$1', [account.id])).rows[0].last_used_at, null);
    assert.equal((await app.db.query('SELECT id FROM tool_calls WHERE workspace_id=$1', [owner.workspaceId])).rowCount, 0);
    const calls = app.fixture.calls.length;
    await assert.rejects(() => service.checkGithub(other, project, account.id), { code: 'NOT_FOUND' });
    assert.equal(app.fixture.calls.length, calls);
    const outage = { ...service, async providerContext() { throw new AppError('PROVIDER_ERROR', 'Unavailable', 502); } };
    await assert.rejects(() => outage.checkGithub(owner, project, account.id), { code: 'PROVIDER_ERROR' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'active');
    const stale = { ...service, async providerContext() { await service.reconnectFixture(owner, project, account.id); throw new AppError('RECONNECT_REQUIRED', 'Old token rejected', 403); } };
    await assert.rejects(() => stale.checkGithub(owner, project, account.id), { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'active');
    const expired = { ...service, async providerContext() { throw new AppError('RECONNECT_REQUIRED', 'Token rejected', 403); } };
    await assert.rejects(() => expired.checkGithub(owner, project, account.id), { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'needs_reauth');
    await service.reconnectFixture(owner, project, account.id);
    await service.disconnect(owner, project, account.id);
    await assert.rejects(() => service.checkGithub(owner, project, account.id), { code: 'NOT_FOUND' });
    assert.equal((await usageService(app.db, 'live')(owner, {})).source, 'live_provider_activity');
  } finally { await app.close(); }
});

test('connection-check HTTP contract enforces dashboard identity, exact origin, strict body and per-owner rate; key choices are project owned', async () => {
  const app = await createApplication(config);
  try {
    await app.app.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${app.app.getHttpServer().address().port}`;
    const identity = identityService(config, app.db, app.redis);
    const session = await identity.demoSignIn('bob');
    const owner = await identity.authenticate(session.token);
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const service = connectionService(config, app.db, app.fixture);
    const account = await service.connectFixture(owner, project, `Health HTTP ${randomUUID()}`);
    const path = `${base}/v1/projects/${project}/connections/${account.id}/check`;
    const headers = { Authorization: `Bearer ${session.token}`, Origin: config.WEB_ORIGIN, 'Content-Type': 'application/json' };
    await app.redis.del(`dashboard:${owner.workspaceId}:${owner.userId}:connection-check`);
    assert.equal((await fetch(path, { method: 'POST', headers: { ...headers, Authorization: `Bearer ch_mcp_${'a'.repeat(43)}` }, body: '{}' })).status, 401);
    assert.equal((await fetch(path, { method: 'POST', headers: { ...headers, Origin: 'https://attacker.example' }, body: '{}' })).status, 403);
    assert.equal((await fetch(path, { method: 'POST', headers, body: '{"tool":"github_create_issue"}' })).status, 400);
    const checked = await fetch(path, { method: 'POST', headers, body: '{}' });
    assert.equal(checked.status, 200);
    const payload = await checked.text();assert.ok(!/accessToken|refreshToken|ghu_|ghr_/.test(payload));
    await app.redis.set(`dashboard:${owner.workspaceId}:${owner.userId}:connection-check`, '6', 'EX', 60);
    const calls = app.fixture.calls.length;
    assert.equal((await fetch(path, { method: 'POST', headers, body: '{}' })).status, 429);
    assert.equal(app.fixture.calls.length, calls);
    const choices = await fetch(`${base}/v1/projects/${project}/mcp-key-tools`, { headers });
    assert.equal(choices.status, 200);assert.ok((await choices.json()).data.items.every((item: { risk: string }) => item.risk === 'read'));
    assert.equal((await fetch(`${base}/v1/projects/${randomUUID()}/mcp-key-tools`, { headers })).status, 404);
    await service.disconnect(owner, project, account.id);
    await app.redis.del(`dashboard:${owner.workspaceId}:${owner.userId}:connection-check`);
  } finally { await app.close(); }
});
