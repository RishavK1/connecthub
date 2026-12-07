import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createPool, ownedProject, transaction } from '../../packages/database/src/index.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { workspaceService } from '../../apps/api/src/modules/workspaces/service.ts';
import { createApplication } from '../../apps/api/src/app.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Integration tests require the isolated local Compose database.');

test('P0 PostgreSQL constraints, provisioning idempotency and project isolation', async () => {
  const db = createPool(config.DATABASE_URL);
  const prefix = `test:${randomUUID()}`;
  // Keep test subjects for inspection; bounded transaction tests roll back their mutations.
  try {
    const alice = await provision(db, `${prefix}:alice`, 'Test Alice');
    const again = await provision(db, `${prefix}:alice`, 'Test Alice');
    const bob = await provision(db, `${prefix}:bob`, 'Test Bob');
    assert.equal(alice.userId, again.userId);
    assert.equal(alice.workspaceId, again.workspaceId);
    const service = workspaceService(db);
    const a = await service.projects(alice);
    const b = await service.projects(bob);
    assert.equal(a.length, 1); assert.equal(b.length, 1);
    assert.notEqual(a[0].id, b[0].id);
    await assert.rejects(() => ownedProject(db, bob, a[0].id), { code: 'NOT_FOUND' });
    await assert.rejects(() => service.renameProject(bob, a[0].id, 'stolen'), { code: 'NOT_FOUND' });
    await assert.rejects(() => service.archiveProject(alice, a[0].id), { code: 'CONFLICT' });
    await assert.rejects(() => service.createProject(alice, 'Excess project'), { code: 'LIMIT_EXCEEDED' });
    await assert.rejects(() => transaction(db, async client => {
      await client.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id)
        VALUES($1,$2,$3,'github',$4,$5,$6,$7,'local')`, [randomUUID(), bob.workspaceId, a[0].id, Buffer.from('encrypted'), Buffer.alloc(12), Buffer.alloc(16), Buffer.from('wrapped')]);
    }), (error: unknown) => !!error && typeof error === 'object' && 'code' in error && error.code === '23503');
    const counts = await db.query('SELECT count(*)::int n FROM projects WHERE workspace_id=$1 AND is_default', [alice.workspaceId]);
    assert.equal(counts.rows[0].n, 1);
  } finally { await db.end(); }
});

test('P0 HTTP authentication, validation, cross-tenant denial, logout and health', async () => {
  const app = await createApplication(config);
  await app.app.listen(0, '127.0.0.1');
  const address = app.app.getHttpServer().address();
  const base = `http://127.0.0.1:${address.port}`;
  async function request(path: string, token?: string, method = 'GET', body?: unknown, origin = config.WEB_ORIGIN) {
    return fetch(base + path, { method, headers: { Origin: origin, ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  }
  try {
    assert.equal((await request('/health/ready')).status, 200);
    assert.equal((await request('/v1/me')).status, 401);
    assert.equal((await request('/v1/me', 'ch_mcp_not-a-dashboard-key')).status, 401);
    const a = await (await request('/v1/local/sign-in', undefined, 'POST', { identity: 'alice' })).json();
    const b = await (await request('/v1/local/sign-in', undefined, 'POST', { identity: 'bob' })).json();
    const alice = await (await request('/v1/me', a.data.token)).json();
    const bob = await (await request('/v1/me', b.data.token)).json();
    assert.notEqual(alice.data.workspace_id, bob.data.workspace_id);
    assert.equal((await request(`/v1/projects/${alice.data.default_project_id}`, b.data.token, 'PATCH', { name: 'stolen' })).status, 404);
    assert.equal((await request(`/v1/projects/${alice.data.default_project_id}/connections`, b.data.token)).status, 404);
    assert.equal((await request('/v1/workspace', a.data.token, 'PATCH', { name: '', workspaceId: bob.data.workspace_id })).status, 400);
    assert.equal((await request('/v1/workspace', a.data.token, 'PATCH', { name: 'New name' }, 'https://malicious.example')).status, 403);
    const catalog = await (await request('/v1/toolkits?q=github', a.data.token)).json();
    assert.equal(catalog.data.items[0].slug, 'github');
    assert.equal(catalog.data.items[0].availability, 'available');
    assert.equal((await request('/v1/local/sign-out', a.data.token, 'POST', {})).status, 200);
    assert.equal((await request('/v1/me', a.data.token)).status, 401);
    assert.equal((await request('/v1/me', b.data.token)).status, 200);
  } finally { await app.close(); }
});

test('returning-user provisioning stays read-only while a workspace mutation holds its row lock', async () => {
  const db = createPool(config.DATABASE_URL);
  const subject = `test:provision-lock:${randomUUID()}`;
  let locked;
  try {
    const owner = await provision(db, subject, 'Returning owner');
    locked = await db.connect();
    await locked.query('BEGIN');
    await locked.query('SELECT id FROM workspaces WHERE id=$1 FOR UPDATE', [owner.workspaceId]);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const again = await Promise.race([provision(db, subject, 'Returning owner'), new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('Returning provision waited on a workspace write lock')), 1500); })]);
      assert.equal(again.userId, owner.userId); assert.equal(again.workspaceId, owner.workspaceId);
      await locked.query('INSERT INTO audit_events(workspace_id,actor_id,action,target_type) VALUES($1,$2,$3,$4)', [owner.workspaceId,owner.userId,'test.lock_order','workspace']);
    } finally { if (timer) clearTimeout(timer); }
    await locked.query('ROLLBACK');
    await db.query("UPDATE workspaces SET state='deleting' WHERE id=$1", [owner.workspaceId]);
    await assert.rejects(() => provision(db, subject, 'Inactive'), { code: 'FORBIDDEN' });
  } finally { if (locked) { await locked.query('ROLLBACK'); locked.release(); } await db.end(); }
});
