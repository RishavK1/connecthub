import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { linearTools, identifyLinear } from '../../packages/integrations/src/linear.ts';
import { startLinearFixture } from '../../packages/test-fixtures/src/linear.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
test('Linear six fixed GraphQL tools reject raw queries, partial errors, scope denial and write retries', async () => {
  const fixture = await startLinearFixture('local');
  const context = () => ({ http: boundedHttp({ base: fixture.origin, allowedHosts: [], token: fixture.token, fixture: { mode: 'local', exactOrigin: fixture.origin } }), requestId: randomUUID(), installationId: 0, permissions: ['read', 'issues:create', 'comments:create'] });
  try {
    assert.equal((await identifyLinear(context().http)).label, 'Linear local fixture');
    assert.equal(linearTools.length, 6);
    for (const tool of linearTools) {
      assert.ok((await tool.execute(context(), tool.example)).data);
      await assert.rejects(() => tool.execute(context(), { ...tool.example, query: 'mutation DeleteEverything' }), { code: 'INVALID_INPUT' });
      const count = fixture.calls.length;
      await assert.rejects(() => tool.execute({ ...context(), permissions: [] }, tool.example), { code: 'PERMISSION_REQUIRED' });
      assert.equal(fixture.calls.length, count);
      fixture.setFailure(503);
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PROVIDER_ERROR' });
      assert.equal(fixture.calls.length - count, 1); // POST reads are conservative, never transparently replayed.
      fixture.setFailure(0); fixture.setGraphqlFailure(true);
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PROVIDER_ERROR' });
      fixture.setGraphqlFailure(false);
    }
  } finally { await fixture.close(); }
});
