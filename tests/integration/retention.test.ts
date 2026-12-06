import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { transaction } from '../../packages/database/src/index.ts';
import { pruneExpiredMetadata } from '../../apps/api/src/modules/maintenance/retention.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Retention tests require the isolated local Compose database');
test('bounded 90-day metadata retention deletes only expired call/audit rows and keeps recent evidence', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:retention:${randomUUID()}`, 'Retention test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [owner.workspaceId])).rows[0].id;
    const tool = (await app.db.query('SELECT id,toolkit_slug,current_version FROM tools ORDER BY id LIMIT 1')).rows[0];
    const insertCall = (startedAt: string) => app.db.query(
      `INSERT INTO tool_calls(workspace_id,project_id,user_id,toolkit_slug,tool_id,version,request_id,status,started_at)
       VALUES($1,$2,$3,$4,$5,$6,$7,'success',$8)`,
      [owner.workspaceId, project, owner.userId, tool.toolkit_slug, tool.id, tool.current_version, randomUUID(), startedAt]);
    const insertAudit = (timestamp: string) => app.db.query(
      `INSERT INTO audit_events(workspace_id,actor_id,action,target_type,timestamp)
       VALUES($1,$2,'retention.test','workspace',$3)`, [owner.workspaceId, owner.userId, timestamp]);
    for (let index = 0; index < 3; index++) {
      await insertCall('2020-01-01T00:00:00Z');
      await insertAudit('2020-01-01T00:00:00Z');
    }
    await insertCall(new Date().toISOString());
    await insertAudit(new Date().toISOString());
    const first = await transaction(app.db, client => pruneExpiredMetadata(client, 2));
    assert.deepEqual(first, { callsRemoved: 2, auditRemoved: 2 });
    const second = await transaction(app.db, client => pruneExpiredMetadata(client, 2));
    assert.deepEqual(second, { callsRemoved: 1, auditRemoved: 1 });
    assert.equal((await app.db.query("SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1 AND started_at<now()-interval '90 days'", [owner.workspaceId])).rows[0].n, 0);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1", [owner.workspaceId])).rows[0].n, 1);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM audit_events WHERE workspace_id=$1 AND timestamp<now()-interval '90 days'", [owner.workspaceId])).rows[0].n, 0);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM audit_events WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 1);
    await assert.rejects(() => transaction(app.db, client => pruneExpiredMetadata(client, 0)));
  } finally { await app.close(); }
});
