import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { notionTools, identifyNotion } from '../../packages/integrations/src/notion.ts';
import { startNotionFixture } from '../../packages/test-fixtures/src/notion.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
test('Notion six canonical tools: versioned HTTP mapping, strict input, missing capabilities, errors and write no-retry', async () => {
  const fixture = await startNotionFixture('local');
  const context = () => ({
    http: boundedHttp({ base: fixture.origin, allowedHosts: [], token: fixture.token, headers: { 'Notion-Version': '2026-12-01' }, fixture: { mode: 'local', exactOrigin: fixture.origin } }),
    requestId: randomUUID(), installationId: 0, permissions: ['content:read', 'content:insert'],
  });
  try {
    assert.equal(notionTools.length, 6);
    assert.equal((await identifyNotion(context().http)).label, 'Notion local fixture');
    for (const tool of notionTools) {
      assert.ok((await tool.execute(context(), tool.example)).data);
      assert.ok(!JSON.stringify(await tool.execute(context(), tool.example)).includes('must-not-return'));
      await assert.rejects(() => tool.execute(context(), { ...tool.example, url: 'http://169.254.169.254' }), { code: 'INVALID_INPUT' });
      const before = fixture.calls.length;
      await assert.rejects(() => tool.execute({ ...context(), permissions: [] }, tool.example), { code: 'PERMISSION_REQUIRED' });
      assert.equal(fixture.calls.length, before);
      fixture.setFailure(503);
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PROVIDER_ERROR' });
      assert.equal(fixture.calls.length - before, tool.risk === 'write' || tool.slug === 'notion_search' ? 1 : 2);
      fixture.setFailure(0);
    }
    await assert.rejects(() => notionTools[5]!.execute(context(), { blockId: '../../secret', paragraphs: ['text'] }), { code: 'INVALID_INPUT' });
  } finally { await fixture.close(); }
});
