import { test } from 'node:test';
import assert from 'node:assert/strict';
import serverless from '../../apps/api/node_modules/serverless-http/serverless-http.js';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';

test('real application over Lambda transport preserves readiness, authentication and exact-origin denial (local fixtures only)', async () => {
  const config = parseConfig(process.env);
  assert.equal(config.APP_MODE, 'local');
  const app = await createApplication(config);
  try {
    const invoke = serverless(app.app.getHttpServer());
    const request = async (path: string, origin = config.WEB_ORIGIN) => await invoke({ httpMethod: 'GET', path,
      headers: { origin, host: new URL(config.API_ORIGIN).host }, body: '', isBase64Encoded: false }, {}) as { statusCode: number; headers: Record<string, string>; body: string };
    assert.equal((await request('/health/ready')).statusCode, 200);
    assert.equal((await request('/v1/me')).statusCode, 401);
    assert.equal((await request('/health/ready', 'https://attacker.example')).statusCode, 403);
    assert.equal(app.app.getHttpServer().listening, false);
  } finally { await app.close(); }
});
