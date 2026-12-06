import { test } from 'node:test';
import assert from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { identityService } from '../../apps/api/src/modules/identity/service.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
test('real HTTP ingress rejects malformed content/targets/credentials without leaking errors or mutating data', async () => {
  const app = await createApplication(config);
  try {
    await app.app.listen(0, '127.0.0.1');
    const address = app.app.getHttpServer().address();
    const session = await identityService(config, app.db, app.redis).demoSignIn('bob');
    const send = (path: string, options: { body?: Buffer | string; extra?: string[]; chunked?: boolean; method?: string; contentType?: string } = {}) => new Promise<{ status: number; body: string; headers: Record<string, unknown> }>((resolve, reject) => {
      const headers = ['Host', `127.0.0.1:${address.port}`, 'Origin', config.WEB_ORIGIN, 'Authorization', `Bearer ${session.token}`, 'Content-Type', options.contentType ?? 'application/json', ...(options.extra ?? [])];
      if (options.body !== undefined && !options.chunked) headers.push('Content-Length', String(Buffer.byteLength(options.body)));
      if (options.chunked) headers.push('Transfer-Encoding', 'chunked');
      const req = httpRequest({ hostname: '127.0.0.1', port: address.port, path, method: options.method ?? 'PATCH', headers }, res => {
        const chunks: Buffer[] = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode!, body: Buffer.concat(chunks).toString('utf8'), headers: res.headers }));
      });
      req.on('error', reject);
      req.setTimeout(3000, () => req.destroy(new Error('HTTP test timeout')));
      req.end(options.body ?? '{"name":"Must not be saved"}');
    });
    const principal = await identityService(config, app.db, app.redis).authenticate(session.token);
    const before = (await app.db.query('SELECT name FROM workspaces WHERE id=$1', [principal.workspaceId])).rows[0].name;
    for (const contentType of ['application/jsonp', 'application/json; charset=latin1', 'text/plain']) {
      assert.equal((await send('/v1/workspace', { contentType, body: '{"name":"Must not be saved"}' })).status, 415);
    }
    for (const body of ['{"name":', '{"__proto__":{}}', '{"constructor":{"x":1}}', '{"name":"x","workspaceId":"forged"}', '['.repeat(22) + '0' + ']'.repeat(22)]) {
      const result = await send('/v1/workspace', { body });
      assert.equal(result.status, 400);
      assert.ok(!result.body.includes('node_modules') && !result.body.includes(session.token));
      assert.equal(result.headers['cache-control'], 'no-store');
      assert.equal(result.headers['x-content-type-options'], 'nosniff');
      assert.match(String(result.headers['x-request-id']), /^[0-9a-f-]{36}$/);
    }
    assert.equal((await send('/v1/workspace', { body: Buffer.from([0x22, 0xc3, 0x28, 0x22]) })).status, 400);
    assert.equal((await send('/v1/workspace', { body: '{}', extra: ['Content-Encoding', 'gzip'] })).status, 415);
    for (const path of ['/v1/../workspace', '/v1/%2e%2e/workspace', 'https://evil.example/v1/workspace', '/v1/workspace?Access_Token=fixture', '/v1/usage?days=7&days=30']) {
      assert.equal((await send(path, { method: 'GET' })).status, 400);
    }
    assert.equal((await send('/v1/workspace', { body: '{}', extra: ['authorization', 'Bearer conflicting'] })).status, 401);
    for (const chunked of [false, true]) {
      const result = await send('/v1/workspace', { body: JSON.stringify({ name: 'x'.repeat(262_144) }), chunked });
      assert.equal(result.status, 413);
    }
    assert.equal((await app.db.query('SELECT name FROM workspaces WHERE id=$1', [principal.workspaceId])).rows[0].name, before);
  } finally { await app.close(); }
});
