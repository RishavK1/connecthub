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

test('concurrent resource creation never exceeds Free caps and rejected connects leave no orphaned credentials', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:cap-races:${randomUUID()}`, 'Cap race test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const keys = keyService(app.db);
    const attempts = await Promise.allSettled(Array.from({ length: 30 }, (_, i) => keys.create(owner, project, { label: `Concurrent ${i}`, allowWrite: false, expiresInDays: 1 })));
    assert.equal(attempts.filter(result => result.status === 'fulfilled').length, 2);
    for (const result of attempts) if (result.status === 'rejected') assert.equal(result.reason.code, 'LIMIT_EXCEEDED');
    const connections = connectionService(config, app.db, app.fixture);
    const accounts = await Promise.allSettled(Array.from({ length: 20 }, (_, i) => connections.connectFixture(owner, project, `Concurrent ${i}`)));
    assert.equal(accounts.filter(result => result.status === 'fulfilled').length, 5);
    for (const result of accounts) if (result.status === 'rejected') assert.equal(result.reason.code, 'LIMIT_EXCEEDED');
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 5);
    const orphaned = await app.db.query('SELECT c.id FROM credentials c LEFT JOIN connected_accounts a ON a.credential_id=c.id WHERE c.workspace_id=$1 AND a.id IS NULL', [owner.workspaceId]);
    assert.equal(orphaned.rowCount, 0);
    const succeeded = attempts.find(result => result.status === 'fulfilled');
    assert.ok(succeeded?.status === 'fulfilled');
    const serialized = JSON.stringify((await keys.list(owner, project)).items);
    assert.ok(!serialized.includes(succeeded.value.key));
    await keys.revoke(owner, project, succeeded.value.id);
    await keys.create(owner, project, { label: 'Revocation frees capacity', allowWrite: false, expiresInDays: 1 });
  } finally { await app.close(); }
});

test('empty key allowlist denies all; stale principals cannot bypass key revocation/expiry/disable or gain write permission', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:key-states:${randomUUID()}`, 'Key state test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const connections = connectionService(config, app.db, app.fixture);
    const account = await connections.connectFixture(owner, project, 'Key state account');
    const keys = keyService(app.db);
    const policy = policyService(app.db);
    const invocations = invocationService(app.db, app.redis, connections);
    const emptyKey = await keys.create(owner, project, { label: 'Deny all explicitly', allowWrite: true, allowedToolIds: [], expiresInDays: 1 });
    const emptyPrincipal = await keys.authenticate(emptyKey.key);
    assert.deepEqual(await policy.visible(emptyPrincipal), []);
    const before = app.fixture.calls.length;
    await assert.rejects(() => invocations.invoke(emptyPrincipal, 'github_list_repositories', {}), { code: 'FORBIDDEN' });
    await keys.revoke(owner, project, emptyKey.id);
    const key = await keys.create(owner, project, { label: 'Mutable state must be rechecked', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    await policy.update(owner, project, { toolkit: 'github', mode: 'direct', enabledTools: ['github_create_issue', 'github_list_repositories'], writeTools: ['github_create_issue'], confirmWriteRisk: true, acknowledgedAccountId: account.id });
    await app.db.query('UPDATE mcp_api_keys SET allow_write=false WHERE id=$1 AND workspace_id=$2', [key.id, owner.workspaceId]);
    await assert.rejects(() => invocations.invoke(principal, 'github_create_issue', { owner: 'fixture', repo: 'example', title: 'Denied despite stale principal' }), { code: 'FORBIDDEN' });
    for (const mutation of [
      "created_at=now()-interval '2 days',expires_at=now()-interval '1 second'",
      "expires_at=now()+interval '1 day',disabled_at=now()",
      'disabled_at=NULL,revoked_at=now()',
    ]) {
      // SQL fragments are fixed test literals, never user input.
      await app.db.query(`UPDATE mcp_api_keys SET ${mutation} WHERE id=$1 AND workspace_id=$2`, [key.id, owner.workspaceId]);
      await assert.rejects(() => keys.authenticate(key.key), { code: 'UNAUTHENTICATED' });
      await assert.rejects(() => invocations.invoke(principal, 'github_list_repositories', {}), { code: 'UNAUTHENTICATED' });
    }
    assert.equal(app.fixture.calls.length, before);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM tool_calls WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
  } finally { await app.close(); }
});

test('key rotation issues one replacement, revokes the old key atomically and preserves scope at the cap', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:key-rotate:${randomUUID()}`, 'Key rotation test');
    const other = await provision(app.db, `test:key-rotate-other:${randomUUID()}`, 'Other rotation test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const otherProject = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [other.workspaceId])).rows[0].id;
    const keys = keyService(app.db);
    const first = await keys.create(owner, project, { label: 'Rotate me', allowWrite: false, allowedToolIds: ['github_list_repositories'], expiresInDays: 30 });
    await keys.create(owner, project, { label: 'Keep capacity', allowWrite: false, expiresInDays: 30 });
    const rotated = await keys.rotate(owner, project, first.id, { expiresInDays: 30 });
    assert.equal(rotated.label, 'Rotate me');
    assert.equal(rotated.allow_write, false);
    assert.equal(rotated.rotatedFrom, first.id);
    assert.equal((await app.db.query('SELECT revoked_at IS NOT NULL AS revoked FROM mcp_api_keys WHERE id=$1', [first.id])).rows[0].revoked, true);
    await assert.rejects(() => keys.authenticate(first.key), { code: 'UNAUTHENTICATED' });
    assert.deepEqual((await keys.authenticate(rotated.key)).allowedToolIds, ['github_list_repositories']);
    // At the Free cap, rotating the replacement still works because the old row
    // is revoked in the same transaction.
    const second = await keys.rotate(owner, project, rotated.id, { expiresInDays: 30 });
    await assert.rejects(() => keys.authenticate(rotated.key), { code: 'UNAUTHENTICATED' });
    assert.ok(await keys.authenticate(second.key));
    await assert.rejects(() => keys.rotate(owner, project, first.id, { expiresInDays: 30 }), { code: 'CONFLICT' });
    await assert.rejects(() => keys.rotate(other, otherProject, first.id, { expiresInDays: 30 }), { code: 'NOT_FOUND' });
    await assert.rejects(() => keys.create(owner, project, { label: 'No third active key', allowWrite: false, expiresInDays: 30 }), { code: 'LIMIT_EXCEEDED' });
    // A concurrent rotation of the same key yields exactly one replacement.
    const single = await keys.create(other, otherProject, { label: 'Concurrent target', allowWrite: false, expiresInDays: 30 });
    const outcomes = await Promise.allSettled([keys.rotate(other, otherProject, single.id, { expiresInDays: 30 }), keys.rotate(other, otherProject, single.id, { expiresInDays: 30 })]);
    assert.equal(outcomes.filter(outcome => outcome.status === 'fulfilled').length, 1);
    for (const outcome of outcomes) if (outcome.status === 'rejected') assert.equal(outcome.reason.code, 'CONFLICT');
    assert.equal((await app.db.query('SELECT count(*)::int n FROM mcp_api_keys WHERE workspace_id=$1 AND revoked_at IS NULL AND disabled_at IS NULL AND expires_at>now()', [other.workspaceId])).rows[0].n, 1);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM mcp_api_keys WHERE workspace_id=$1 AND revoked_at IS NULL AND disabled_at IS NULL AND expires_at>now()', [owner.workspaceId])).rows[0].n, 2);
  } finally { await app.close(); }
});
