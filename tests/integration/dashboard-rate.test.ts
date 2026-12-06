import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { enforceDashboardRate } from '../../apps/api/src/http/rate-limit.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('dashboard rate admission is atomic, tenant-separated, bounded in Redis and independent of project rotation', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:dashboard-rate:${randomUUID()}`, 'Dashboard rate');
    const other = await provision(app.db, `test:dashboard-other:${randomUUID()}`, 'Other dashboard rate');
    const outcomes = await Promise.allSettled(Array.from({ length: 50 }, () => enforceDashboardRate(app.redis, owner, 'POST', `/v1/projects/${randomUUID()}/mcp-keys`)));
    assert.equal(outcomes.filter(result => result.status === 'fulfilled').length, 20);
    for (const outcome of outcomes) if (outcome.status === 'rejected') assert.equal(outcome.reason.code, 'RATE_LIMITED');
    await enforceDashboardRate(app.redis, other, 'POST', `/v1/projects/${randomUUID()}/mcp-keys`);
    await enforceDashboardRate(app.redis, owner, 'GET', '/v1/toolkits');
    await enforceDashboardRate(app.redis, owner, 'PATCH', '/v1/workspace');
    const ttl = await app.redis.pttl(`dashboard:${owner.workspaceId}:${owner.userId}:key-create`);
    assert.ok(ttl > 0 && ttl <= 60_000);
  } finally { await app.close(); }
});
