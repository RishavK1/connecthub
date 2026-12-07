import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { identityService } from '../../apps/api/src/modules/identity/service.ts';

test('combined connection view resolves the session owner and rejects client tenant/project overrides', async () => {
  const config = parseConfig(process.env);
  assert.equal(config.APP_MODE, 'local');
  const app = await createApplication(config);
  try {
    await app.app.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${app.app.getHttpServer().address().port}`;
    const identity = identityService(config, app.db, app.redis);
    const alice = await identity.demoSignIn('alice'), bob = await identity.demoSignIn('bob');
    const request = async (token: string, suffix = '') => fetch(`${base}/v1/connection-view${suffix}`, { headers: { Authorization: `Bearer ${token}`, Origin: config.WEB_ORIGIN } });
    const a = await (await request(alice.token, '?toolkit=github')).json();
    const b = await (await request(bob.token)).json();
    assert.notEqual(a.data.me.workspace_id, b.data.me.workspace_id);
    assert.equal(a.data.detail.slug, 'github');
    assert.equal(b.data.detail, null);
    assert.ok(a.data.accounts.every((item: { project_id: string }) => item.project_id === a.data.me.default_project_id));
    assert.ok(b.data.accounts.every((item: { project_id: string }) => item.project_id === b.data.me.default_project_id));
    assert.equal((await request(bob.token, `?toolkit=github&project=${a.data.me.default_project_id}`)).status, 400);
    assert.equal((await request(bob.token, '?toolkit=unsupported')).status, 400);
    const key = await fetch(`${base}/v1/connection-view`, { headers: { Authorization: `Bearer ch_mcp_${'a'.repeat(43)}` } });
    assert.equal(key.status, 401);
    await identity.logout(alice.token);
    assert.equal((await request(alice.token)).status, 401);
  } finally { await app.close(); }
});
