import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { slackTools, identifySlack } from '../../packages/integrations/src/slack.ts';
import { startSlackFixture } from '../../packages/test-fixtures/src/slack.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
test('Slack six HTTP mappings enforce bounded public channels/scopes, normalize 200 errors and never retry messages', async () => {
  const fixture = await startSlackFixture('local');
  const context = () => ({ http: boundedHttp({ base: fixture.origin, allowedHosts: [], token: fixture.token, fixture: { mode: 'local', exactOrigin: fixture.origin } }), requestId: randomUUID(), installationId: 0, permissions: ['channels:read', 'channels:history', 'chat:write'] });
  try {
    assert.equal((await identifySlack(context().http)).label, 'Slack local fixture');
    assert.equal(slackTools.length, 6);
    for (const tool of slackTools) {
      assert.ok((await tool.execute(context(), tool.example)).data);
      await assert.rejects(() => tool.execute(context(), { ...tool.example, impersonate: 'owner' }), { code: 'INVALID_INPUT' });
      const count = fixture.calls.length;
      await assert.rejects(() => tool.execute({ ...context(), permissions: [] }, tool.example), { code: 'PERMISSION_REQUIRED' });
      assert.equal(fixture.calls.length, count);
      fixture.setFailure(503);
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PROVIDER_ERROR' });
      assert.equal(fixture.calls.length - count, tool.risk === 'write' ? 1 : 2);
      fixture.setFailure(0); fixture.setSlackError('not_allowed_token_type');
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PERMISSION_REQUIRED' });
      fixture.setSlackError('token_revoked');
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'RECONNECT_REQUIRED' });
      fixture.setSlackError('');
    }
    await assert.rejects(() => slackTools[4]!.execute(context(), { channelId: 'D012AB3CD', text: 'No DM escalation' }), { code: 'INVALID_INPUT' });
  } finally { await fixture.close(); }
});
