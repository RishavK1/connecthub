import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { policyService } from '../../apps/api/src/modules/mcp/policy.ts';
import { invocationService } from '../../apps/api/src/modules/usage/admission.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('provider failures count once, safe retry counts once, ambiguous writes stay unknown and leases release on every outcome', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:failure-recovery:${randomUUID()}`, 'Failure recovery');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture);
    const account = await connections.connectFixture(owner, project, 'Failure fixture');
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Recovery test', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const policy = policyService(app.db);
    await policy.update(owner, project, { toolkit: 'github', mode: 'direct',
      enabledTools: ['github_list_repositories', 'github_create_issue'], writeTools: ['github_create_issue'],
      confirmWriteRisk: true, acknowledgedAccountId: account.id });
    const invocations = invocationService(app.db, app.redis, connections);
    const quota = async () => (await app.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0]?.admitted_count ?? 0;
    const lease = `invocations:${owner.workspaceId}:${owner.userId}`;
    const initialCalls = app.fixture.calls.length;
    app.fixture.setFailure(503);
    await assert.rejects(() => invocations.invoke(principal, 'github_list_repositories', {}), { code: 'PROVIDER_ERROR' });
    assert.equal(app.fixture.calls.length - initialCalls, 2);
    assert.equal(await quota(), 1);
    assert.equal(await app.redis.zcard(lease), 0);
    const beforeWrite = app.fixture.calls.length;
    await assert.rejects(() => invocations.invoke(principal, 'github_create_issue', { owner: 'fixture', repo: 'example', title: 'Ambiguous fixture write' }), { code: 'PROVIDER_ERROR' });
    assert.equal(app.fixture.calls.length - beforeWrite, 1);
    assert.equal(await quota(), 2);
    assert.equal(await app.redis.zcard(lease), 0);
    const rows = (await app.db.query('SELECT status,error_code FROM tool_calls WHERE workspace_id=$1 ORDER BY started_at', [owner.workspaceId])).rows;
    assert.deepEqual(rows.map(row => row.status), ['error', 'unknown']);
    app.fixture.setFailure(401);
    await assert.rejects(() => invocations.invoke(principal, 'github_list_repositories', {}), { code: 'RECONNECT_REQUIRED' });
    assert.equal(await quota(), 3);
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'needs_reauth');
    assert.deepEqual(await policy.visible(principal), []);
    const stoppedAt = app.fixture.calls.length;
    await assert.rejects(() => invocations.invoke(principal, 'github_list_repositories', {}), { code: 'FORBIDDEN' });
    assert.equal(app.fixture.calls.length, stoppedAt);
    assert.equal(await quota(), 3);
    assert.equal(await app.redis.zcard(lease), 0);
  } finally { await app.close(); }
});

test('crashed concurrency leases expire logically, full/rate buckets deny before provider and quota admission', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:lease-recovery:${randomUUID()}`, 'Lease recovery');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture);
    await connections.connectFixture(owner, project, 'Lease fixture');
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Lease test', allowWrite: false, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const invoke = () => invocationService(app.db, app.redis, connections).invoke(principal, 'github_list_repositories', {});
    const lease = `invocations:${owner.workspaceId}:${owner.userId}`;
    const rate = `rate:${owner.workspaceId}:${owner.userId}`;
    const before = app.fixture.calls.length;
    await app.redis.zadd(lease, Date.now() + 60_000, 'held-1', Date.now() + 60_000, 'held-2', Date.now() + 60_000, 'held-3');
    await assert.rejects(invoke, { code: 'RATE_LIMITED' });
    assert.equal(app.fixture.calls.length, before);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
    // Emulate expiry deterministically without sleeping or deleting other users' leases.
    await app.redis.zadd(lease, Date.now() - 1, 'held-1', Date.now() - 1, 'held-2', Date.now() - 1, 'held-3');
    assert.ok((await invoke()).data);
    assert.equal(await app.redis.zcard(lease), 0);
    await app.redis.set(rate, '30', 'PX', 60_000);
    await assert.rejects(invoke, { code: 'RATE_LIMITED' });
    assert.equal(app.fixture.calls.length, before + 1);
    assert.equal((await app.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0].admitted_count, 1);
    assert.equal(await app.redis.zcard(lease), 0);
  } finally { await app.close(); }
});
