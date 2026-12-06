import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { hubspotTools, hubspotPermissions, identifyHubspot } from '../../packages/integrations/src/hubspot.ts';
import { startHubspotFixture } from '../../packages/test-fixtures/src/hubspot.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
test('HubSpot six HTTP tools: fixed CRM projection, safe paging cursor, scopes, errors and no write retry; introspection uses form body not token URL', async () => {
  const fixture = await startHubspotFixture('local');
  const context = () => ({ http: boundedHttp({ base: fixture.origin, allowedHosts: [], token: fixture.token, fixture: { mode: 'local', exactOrigin: fixture.origin } }),
    requestId: randomUUID(), installationId: 0, permissions: [...hubspotPermissions] });
  try {
    const identity = await identifyHubspot(context().http, { clientId: 'fixture-client', clientSecret: 'fixture-secret', accessToken: fixture.token });
    assert.equal(identity.reference, '123:456');
    assert.ok(!JSON.stringify(identity).includes('must-not-return'));
    assert.equal(fixture.calls.at(-1)?.contentType, 'application/x-www-form-urlencoded');
    assert.ok(!JSON.stringify(fixture.calls).includes(fixture.token));
    assert.equal(hubspotTools.length, 6);
    for (const tool of hubspotTools) {
      const result = await tool.execute(context(), tool.example);
      assert.ok(!JSON.stringify(result).includes('must-not-return'));
      assert.ok(!JSON.stringify(result).includes('evil.example'));
      if (tool.slug === 'hubspot_list_contacts') assert.equal(result.nextCursor, '102');
      await assert.rejects(() => tool.execute(context(), { ...tool.example, properties: { lifecyclestage: 'customer' } }), { code: 'INVALID_INPUT' });
      const before = fixture.calls.length;
      await assert.rejects(() => tool.execute({ ...context(), permissions: [] }, tool.example), { code: 'PERMISSION_REQUIRED' });
      assert.equal(fixture.calls.length, before);
      fixture.setFailure(503);
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PROVIDER_ERROR' });
      assert.equal(fixture.calls.length - before, tool.risk === 'write' ? 1 : 2);
      fixture.setFailure(0);
    }
    const update = hubspotTools.find(tool => tool.slug === 'hubspot_update_contact')!;
    const before = fixture.calls.length;
    await assert.rejects(() => update.execute(context(), { contactId: '101' }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => update.execute(context(), { ...update.example, email: 'changed@example.test' }), { code: 'INVALID_INPUT' });
    assert.equal(fixture.calls.length, before);
    fixture.setFailure(409);
    await assert.rejects(() => hubspotTools.find(tool => tool.slug === 'hubspot_create_contact')!.execute(context(), { email: 'fixture@example.test' }), { code: 'CONFLICT' });
    assert.equal(fixture.calls.length, before + 1);
  } finally { await fixture.close(); }
});
