import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { identityService } from '../../apps/api/src/modules/identity/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';

const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');

test('confirmed HTTP key rotation preserves restrictions, rejects escalation, and revokes the old credential', async () => {
  const app = await createApplication(config);
  const createdIds: string[] = [];
  let project: string | undefined;
  let headers: Record<string, string> | undefined;
  let base = '';
  try {
    await app.app.listen(0, '127.0.0.1');
    base = `http://127.0.0.1:${app.app.getHttpServer().address().port}`;
    const identity = identityService(config, app.db, app.redis);
    const session = await identity.demoSignIn('alice');
    const owner = await identity.authenticate(session.token);
    project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [owner.workspaceId])).rows[0].id;
    headers = { Origin: config.WEB_ORIGIN, Authorization: `Bearer ${session.token}`, 'Content-Type': 'application/json' };
    const prefix = `${base}/v1/projects/${project}/mcp-keys`;
    const response = await fetch(prefix, { method: 'POST', headers, body: JSON.stringify({ label: `HTTP rotation ${randomUUID()}`, allowedToolIds: ['github_list_repositories'] }) });
    assert.equal(response.status, 200);
    const original = (await response.json()).data;
    createdIds.push(original.id);
    const requestHeaders = headers;
    const rotate = (body: object) => fetch(`${prefix}/${original.id}/rotate`, { method: 'POST', headers: requestHeaders, body: JSON.stringify(body) });
    for (const body of [{}, { confirmation: 'WRONG' }, { confirmation: 'ROTATE KEY', allowWrite: true }, { confirmation: 'ROTATE KEY', expiresInDays: 366 }]) {
      assert.equal((await rotate(body)).status, 400);
    }
    assert.equal((await keyService(app.db).authenticate(original.key)).allowWrite, false);
    const other = await identity.demoSignIn('bob');
    const foreign = await fetch(`${prefix}/${original.id}/rotate`, { method: 'POST', headers: { ...headers, Authorization: `Bearer ${other.token}` }, body: JSON.stringify({ confirmation: 'ROTATE KEY' }) });
    assert.equal(foreign.status, 404);
    assert.equal((await keyService(app.db).authenticate(original.key)).allowWrite, false);
    const rotatedResponse = await rotate({ confirmation: 'ROTATE KEY', label: 'Rotated HTTP key', expiresInDays: 7 });
    assert.equal(rotatedResponse.status, 200);
    const replacement = (await rotatedResponse.json()).data;
    createdIds.push(replacement.id);
    assert.equal(replacement.rotatedFrom, original.id);
    assert.equal(replacement.label, 'Rotated HTTP key');
    await assert.rejects(() => keyService(app.db).authenticate(original.key), { code: 'UNAUTHENTICATED' });
    const principal = await keyService(app.db).authenticate(replacement.key);
    assert.equal(principal.allowWrite, false);
    assert.deepEqual(principal.allowedToolIds, ['github_list_repositories']);
    assert.equal((await rotate({ confirmation: 'ROTATE KEY' })).status, 409);
    const list = await fetch(prefix, { headers });
    const masked = await list.text();
    assert.ok(!masked.includes(original.key) && !masked.includes(replacement.key));
  } finally {
    if (project && headers) for (const id of createdIds) await fetch(`${base}/v1/projects/${project}/mcp-keys/${id}`, { method: 'DELETE', headers, body: JSON.stringify({ confirmation: 'REVOKE KEY' }) });
    await app.close();
  }
});

test('confirmed HTTP OAuth configuration is encrypted, masked, tenant-bound and removable without leaking its secret', async () => {
  const app = await createApplication(config);
  let createdId: string | undefined;
  let prefix = '';
  let headers: Record<string, string> | undefined;
  try {
    await app.app.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${app.app.getHttpServer().address().port}`;
    const identity = identityService(config, app.db, app.redis);
    const session = await identity.demoSignIn('alice');
    const owner = await identity.authenticate(session.token);
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [owner.workspaceId])).rows[0].id;
    headers = { Origin: config.WEB_ORIGIN, Authorization: `Bearer ${session.token}`, 'Content-Type': 'application/json' };
    prefix = `${base}/v1/projects/${project}/auth-configs`;
    const existing = (await (await fetch(prefix, { headers })).json()).data.items;
    const toolkit = ['notion', 'linear', 'github'].find(slug => !existing.some((row: { toolkit_slug: string; status: string }) => row.toolkit_slug === slug && row.status === 'active'));
    assert.ok(toolkit, 'A test configuration slot must be available; never replace an existing configuration');
    const secret = `synthetic-fixture-secret-${randomUUID()}`;
    const input = { toolkit, clientId: `fixture-${randomUUID()}`, clientSecret: secret, scopes: [], confirmation: 'STORE OAUTH CLIENT' };
    for (const body of [{ ...input, confirmation: undefined }, { ...input, clientId: 'invalid client' }, { ...input, scopes: ['unreviewed-scope'] }, { ...input, extra: true }]) {
      const result: Response = await fetch(prefix, { method: 'POST', headers, body: JSON.stringify(body) });
      assert.equal(result.status, 400);
      assert.equal((await result.text()).includes(secret), false);
    }
    const response = await fetch(prefix, { method: 'POST', headers, body: JSON.stringify(input) });
    assert.equal(response.status, 200);
    const text = await response.text();
    assert.equal(text.includes(secret), false);
    const created = JSON.parse(text).data;
    createdId = created.id;
    assert.equal(created.secretConfigured, true);
    const stored = (await app.db.query('SELECT c.id,c.ciphertext FROM credentials c JOIN auth_configs a ON a.encrypted_secret_id=c.id WHERE a.id=$1', [createdId])).rows[0];
    assert.equal(stored.ciphertext.includes(Buffer.from(secret)), false);
    assert.equal((await (await fetch(prefix, { headers })).text()).includes(secret), false);
    const other = await identity.demoSignIn('bob');
    const foreign = await fetch(`${prefix}/${createdId}/disable`, { method: 'POST', headers: { ...headers, Authorization: `Bearer ${other.token}` }, body: JSON.stringify({ confirmation: 'DISABLE AUTH CONFIG' }) });
    assert.equal(foreign.status, 404);
    const disabled = await fetch(`${prefix}/${createdId}/disable`, { method: 'POST', headers, body: JSON.stringify({ confirmation: 'DISABLE AUTH CONFIG' }) });
    assert.equal(disabled.status, 200);
    assert.equal((await app.db.query('SELECT encrypted_secret_id FROM auth_configs WHERE id=$1', [createdId])).rows[0].encrypted_secret_id, null);
    assert.equal((await app.db.query('SELECT id FROM credentials WHERE id=$1', [stored.id])).rowCount, 0);
  } finally {
    if (createdId && headers) await fetch(`${prefix}/${createdId}/disable`, { method: 'POST', headers, body: JSON.stringify({ confirmation: 'DISABLE AUTH CONFIG' }) });
    await app.close();
  }
});
