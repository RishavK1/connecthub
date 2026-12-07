import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { startGithubFixture } from '../../packages/test-fixtures/src/github.ts';
import { boundedHttp, isPublicAddress } from '../../packages/integration-core/src/http.ts';
import { githubTools, identifyGithub } from '../../packages/integrations/src/github.ts';
import type { ProviderHttp } from '../../packages/integration-core/src/index.ts';
import { InstallationChoiceRequired } from '../../packages/integration-core/src/oauth.ts';

test('GitHub discovers personal installations without IDs and refuses ambiguous, suspended or truncated selections', async () => {
  const installation = (id: number, account = 42, suspended_at: string | null = null) => ({ id, account: { id: account }, suspended_at, permissions: { metadata: 'read', issues: 'read' } });
  const identify = (installations: unknown[], total_count = installations.length, installationId = 0) => {
    const http: ProviderHttp = { async request(input) { return { headers: {}, data: input.path === '/user' ? { id: 42, login: 'synthetic-owner' } : { total_count, installations } }; } };
    return identifyGithub({ http, requestId: randomUUID(), permissions: [], installationId });
  };
  assert.equal((await identify([installation(7)])).installationId, 7);
  await assert.rejects(() => identify([installation(7), installation(8, 99)]), InstallationChoiceRequired);
  assert.equal((await identify([installation(8, 99)])).installationId, 8);
  for (const entries of [[], [installation(7, 42, '2026-01-01')], [installation(8, 99), installation(9, 100)]]) await assert.rejects(() => identify(entries), InstallationChoiceRequired);
  await assert.rejects(() => identify([installation(8, 99)], 101), { code: 'PERMISSION_REQUIRED' });
  await assert.rejects(() => identify([installation(7)], 1, 99), { code: 'PERMISSION_REQUIRED' });
  assert.equal((await identify([installation(8, 99), installation(9, 100)], 2, 9)).installationId, 9);
});

test('transport rejects private, mapped, multicast, reserved and metadata addresses', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '172.16.1.1', '192.168.1.1', '100.64.1.1', '224.0.0.1', '::1', '::ffff:127.0.0.1', 'fe80::1', 'fc00::1', '2001:db8::1', 'garbage']) assert.equal(isPublicAddress(ip), false, ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) assert.equal(isPublicAddress(ip), true, ip);
  for (const base of ['http://api.github.com', 'https://127.0.0.1', 'https://api.github.com:444', 'https://api.github.com.evil.example', 'https://api.github.com/path']) assert.throws(() => boundedHttp({ base, allowedHosts: ['api.github.com'], token: 'test' }));
});
test('GitHub six tools use actual bounded HTTP fixtures, strip extra output, validate, deny scope, normalize errors and never retry writes', async () => {
  const fixture = await startGithubFixture('local');
  const http = () => boundedHttp({ base: fixture.origin, allowedHosts: [], token: fixture.token, fixture: { mode: 'local', exactOrigin: fixture.origin } });
  const ctx = () => ({ http: http(), requestId: randomUUID(), permissions: ['metadata:read', 'issues:read', 'issues:write'], installationId: 1 });
  try {
    assert.equal(githubTools.length, 6);
    assert.equal((await identifyGithub(ctx())).label, 'github-local-fixture');
    for (const tool of githubTools) {
      const result = await tool.execute(ctx(), tool.example);
      assert.ok(result.data);
      assert.ok(!JSON.stringify(result).includes('temp_clone_token'));
      assert.ok(!JSON.stringify(result).includes('must-not-appear'));
      await assert.rejects(() => tool.execute(ctx(), { ...tool.example, arbitraryUrl: 'http://169.254.169.254' }), { code: 'INVALID_INPUT' });
      const count = fixture.calls.length;
      await assert.rejects(() => tool.execute({ ...ctx(), permissions: [] }, tool.example), { code: 'PERMISSION_REQUIRED' });
      assert.equal(fixture.calls.length, count);
      fixture.setFailure(503);
      await assert.rejects(() => tool.execute(ctx(), tool.example), { code: 'PROVIDER_ERROR' });
      assert.equal(fixture.calls.length - count, tool.risk === 'write' ? 1 : 2);
      fixture.setFailure(0);
    }
    fixture.setResponseSize(1048577);
    await assert.rejects(() => githubTools[0]!.execute(ctx(), {}), { code: 'PROVIDER_ERROR' });
    fixture.setResponseSize(0);
    for (const path of ['//evil.example', '/%2e%2e/secret', '/repos\\secret']) await assert.rejects(() => http().request({ method: 'GET', path, safeRead: true }));
  } finally { await fixture.close(); }
});
