import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { calendarTools, calendarPermissions, identifyCalendar } from '../../packages/integrations/src/calendar.ts';
import { startCalendarFixture } from '../../packages/test-fixtures/src/calendar.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';

test('Calendar six HTTP tools: scopes, bounded input, output projection, error mapping and no write retries', async () => {
  const fixture = await startCalendarFixture('local');
  const context = () => ({ http: boundedHttp({ base: fixture.origin, allowedHosts: [], token: fixture.token, fixture: { mode: 'local', exactOrigin: fixture.origin } }),
    requestId: randomUUID(), installationId: 0, permissions: Object.values(calendarPermissions) });
  try {
    assert.equal((await identifyCalendar(context().http)).reference, 'fixture@example.test');
    assert.equal(calendarTools.length, 6);
    for (const tool of calendarTools) {
      const result = await tool.execute(context(), tool.example);
      assert.ok(result.data);
      assert.ok(!JSON.stringify(result).includes('must-not-return'));
      await assert.rejects(() => tool.execute(context(), { ...tool.example, url: 'https://evil.example' }), { code: 'INVALID_INPUT' });
      const count = fixture.calls.length;
      await assert.rejects(() => tool.execute({ ...context(), permissions: [] }, tool.example), { code: 'PERMISSION_REQUIRED' });
      assert.equal(fixture.calls.length, count);
      fixture.setFailure(503);
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PROVIDER_ERROR' });
      assert.equal(fixture.calls.length - count, tool.risk === 'write' || tool.slug === 'calendar_get_freebusy' ? 1 : 2);
      fixture.setFailure(0);
    }
    const update = calendarTools.find(tool => tool.slug === 'calendar_update_event')!;
    const count = fixture.calls.length;
    await assert.rejects(() => update.execute(context(), update.example), { code: 'CONFLICT' });
    assert.equal(fixture.calls.length, count + 1);
    assert.equal(fixture.calls.at(-1)?.ifMatch, '"fixture-v1"');
    fixture.setFreebusyError(true);
    const availability = calendarTools.find(tool => tool.slug === 'calendar_get_freebusy')!;
    assert.match(JSON.stringify(await availability.execute(context(), availability.example)), /notFound/);
    for (const invalid of [
      { calendarIds: ['primary', 'primary'], timeMin: '2026-12-10T10:00:00Z', timeMax: '2026-12-10T11:00:00Z' },
      { calendarIds: ['primary'], timeMin: '2026-12-11T10:00:00Z', timeMax: '2026-12-10T11:00:00Z' },
      { calendarIds: ['primary'], timeMin: '2026-01-01T00:00:00Z', timeMax: '2026-12-01T00:00:00Z' },
    ]) {
      const before = fixture.calls.length;
      await assert.rejects(() => availability.execute(context(), invalid), { code: 'INVALID_INPUT' });
      assert.equal(fixture.calls.length, before);
    }
  } finally { await fixture.close(); }
});
