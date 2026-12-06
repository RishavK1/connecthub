import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { gmailTools, gmailPermissions, identifyGmail } from '../../packages/integrations/src/gmail.ts';
import { startGmailFixture } from '../../packages/test-fixtures/src/gmail.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
test('Gmail six fixture mappings: metadata projection, least tool permissions, failures, no send/draft retries and injection-safe MIME', async () => {
  const fixture = await startGmailFixture('local');
  const context = () => ({ http: boundedHttp({ base: fixture.origin, allowedHosts: [], token: fixture.token, fixture: { mode: 'local', exactOrigin: fixture.origin } }),
    requestId: randomUUID(), installationId: 0, senderEmail: 'sender@example.test', permissions: Object.values(gmailPermissions) });
  try {
    assert.equal((await identifyGmail(context().http)).senderEmail, 'sender@example.test');
    assert.equal(gmailTools.length, 6);
    for (const tool of gmailTools) {
      assert.ok(!JSON.stringify(await tool.execute(context(), tool.example)).includes('must-not-return'));
      await assert.rejects(() => tool.execute(context(), { ...tool.example, from: 'forged@example.test' }), { code: 'INVALID_INPUT' });
      const before = fixture.calls.length;
      await assert.rejects(() => tool.execute({ ...context(), permissions: [] }, tool.example), { code: 'PERMISSION_REQUIRED' });
      assert.equal(fixture.calls.length, before);
      fixture.setFailure(503);
      await assert.rejects(() => tool.execute(context(), tool.example), { code: 'PROVIDER_ERROR' });
      assert.equal(fixture.calls.length - before, tool.risk === 'write' ? 1 : 2);
      fixture.setFailure(0);
    }
    const send = gmailTools.find(tool => tool.slug === 'gmail_send_message')!;
    const before = fixture.calls.length;
    for (const input of [
      { ...send.example, subject: 'Test\r\nBcc: victim@example.test' },
      { ...send.example, to: ['safe@example.test\r\nBcc: victim@example.test'] },
      { ...send.example, to: ['same@example.test', 'SAME@example.test'] },
      { ...send.example, raw: 'arbitrary MIME' },
      { ...send.example, cc: ['unexpected@example.test'] },
    ]) await assert.rejects(() => send.execute(context(), input), { code: 'INVALID_INPUT' });
    await assert.rejects(() => send.execute({ ...context(), senderEmail: '' }, send.example), { code: 'RECONNECT_REQUIRED' });
    assert.equal(fixture.calls.length, before);
    const subject = 'Unicode café 🙂 '.repeat(12);
    const text = 'Literal body\nBcc: not-a-header@example.test\nHello café 🙂';
    await send.execute(context(), { to: ['recipient@example.test', 'second@example.test'], subject, text });
    const mime = fixture.calls.at(-1)!.mime!;
    const [headers, encoded] = mime.split('\r\n\r\n');
    assert.ok(headers!.startsWith('From: sender@example.test'));
    assert.ok(!/^\s*Bcc:/m.test(headers!));
    assert.equal(Buffer.from(encoded!, 'base64').toString('utf8'), text.replaceAll('\n', '\r\n'));
    const words = [...headers!.matchAll(/=\?UTF-8\?B\?([^?]+)\?=/g)];
    assert.equal(words.map(word => Buffer.from(word[1]!, 'base64').toString('utf8')).join(''), subject);
    assert.ok(words.every(word => word[0].length <= 75));
    assert.ok(mime.split('\r\n').every(line => Buffer.byteLength(line) <= 998));
  } finally { await fixture.close(); }
});
