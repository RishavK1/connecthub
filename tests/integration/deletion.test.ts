import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { transaction } from '../../packages/database/src/index.ts';
import { workspaceService } from '../../apps/api/src/modules/workspaces/service.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { processOneLocalDeletion } from '../../apps/api/src/modules/maintenance/deletion.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Deletion tests require the isolated local Compose database');
test('workspace deletion denies access immediately, rejects stale session and purges only its fixture credentials in bounded maintenance', async () => {
  const app = await createApplication(config);
  try {
    const alice = await provision(app.db, `test:delete:${randomUUID()}`, 'Deletion test');
    const bob = await provision(app.db, `test:retained:${randomUUID()}`, 'Retained test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [alice.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture);
    await connections.connectFixture(alice, project, 'Disposable fixture');
    const keys = keyService(app.db);
    const key = await keys.create(alice, project, { label: 'Disposable key', allowWrite: false, expiresInDays: 1 });
    const service = workspaceService(app.db);
    await assert.rejects(() => service.requestDeletion({ ...alice, authenticatedAt: Date.now() - 301_000 }), { code: 'UNAUTHENTICATED' });
    await service.requestDeletion(alice);
    await assert.rejects(() => keys.authenticate(key.key), { code: 'UNAUTHENTICATED' });
    await assert.rejects(() => service.me(alice), { code: 'UNAUTHENTICATED' });
    await assert.rejects(() => provision(app.db, alice.subject, 'No resurrection'), { code: 'FORBIDDEN' });
    let complete = false;
    for (let index = 0; index < 10 && !complete; index++) {
      await transaction(app.db, client => processOneLocalDeletion(client));
      const job = await app.db.query('SELECT state FROM deletion_jobs WHERE workspace_id=$1', [alice.workspaceId]);
      complete = job.rows[0].state === 'complete';
    }
    assert.ok(complete);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [alice.workspaceId])).rows[0].n, 0);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1', [alice.workspaceId])).rows[0].n, 0);
    assert.equal((await service.me(bob)).id, bob.userId);
  } finally { await app.close(); }
});
