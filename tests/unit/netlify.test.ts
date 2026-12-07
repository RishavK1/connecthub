import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { createServer } from 'node:http';
import type { IncomingMessage } from 'node:http';
import { parseConfig, ConfigurationError } from '../../packages/config/src/index.ts';
import { netlifyHandler } from '../../apps/api/src/netlify.ts';
import { checkNetlify } from '../../scripts/check-netlify.ts';
import { inspectRequest } from '../../apps/api/src/http/input.ts';
import { readBody } from '../../apps/api/src/http/input.ts';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

const ref = 'a'.repeat(20);
const env = { ...parseEnv(readFileSync('.env.example', 'utf8')), APP_MODE: 'auth-test', AUTH_HOSTING: 'netlify',
  AUTH_DATABASE_PROVIDER: 'supabase', DATABASE_SCHEMA: 'connecthub', SUPABASE_PROJECT_REF: ref,
  WEB_ORIGIN: 'https://connecthub-development.netlify.app', API_ORIGIN: 'https://connecthub-api-development.netlify.app',
  NEXT_PUBLIC_API_ORIGIN: 'https://connecthub-api-development.netlify.app', CLERK_MCP_RESOURCE_URL: 'https://connecthub-api-development.netlify.app/mcp',
  DATABASE_URL: `postgresql://connecthub_app.${ref}:synthetic@aws-1-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=verify-full`,
  REDIS_URL: 'rediss://default:synthetic@synthetic.upstash.io:6379/0', CLERK_SECRET_KEY: 'sk_test_synthetic',
  NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: 'pk_test_synthetic', CLERK_ISSUER: 'https://synthetic.clerk.accounts.dev' };

test('GitHub hosted development requires an explicit owner, server vault and narrow managed-service configuration', () => {
  const development = { ...env, APP_MODE: 'live-test', DEVELOPMENT_ACCESS: 'github-read-only', DEVELOPMENT_OWNER_SUBJECTS: 'user_synthetic',
    VAULT_BACKEND: 'server', SERVER_VAULT_KEYRING: JSON.stringify({ 'server-v1': '1'.repeat(64) }), SERVER_VAULT_ACTIVE_KEY_ID: 'server-v1',
    GITHUB_APP_CLIENT_ID: 'Iv1.synthetic', GITHUB_APP_CLIENT_SECRET: 'synthetic-secret' };
  assert.equal(parseConfig(development).DEVELOPMENT_ACCESS, 'github-read-only');
  assert.doesNotThrow(() => checkNetlify(development, 'api'));
  for (const change of [{ DEVELOPMENT_ACCESS: 'none' }, { DEVELOPMENT_OWNER_SUBJECTS: '' }, { APP_MODE: 'production' },
    { APP_MODE: 'auth-test' }, { AUTH_HOSTING: 'loopback' }, { VAULT_BACKEND: 'kms' }, { SERVER_VAULT_KEYRING: '' },
    { GITHUB_APP_CLIENT_SECRET: '' }, { NOTION_CLIENT_SECRET: 'synthetic' }, { BILLING_ENABLED: 'true' },
    { DATABASE_SCHEMA: 'public' }, { REDIS_URL: development.REDIS_URL.replace('rediss:', 'redis:') },
    { DATABASE_URL: development.DATABASE_URL.replace('connecthub_app.', 'postgres.') }]) {
    assert.throws(() => parseConfig({ ...development, ...change }), ConfigurationError);
  }
});

test('hosted API accepts only its canonical Host and ignores forwarded host claims', () => {
  const request = (host: string) => ({ headers: { host, 'x-forwarded-host': new URL(env.API_ORIGIN).host }, rawHeaders: [], url: '/v1/me' }) as unknown as IncomingMessage;
  assert.equal(inspectRequest(request(new URL(env.API_ORIGIN).host), env.API_ORIGIN).pathname, '/v1/me');
  for (const host of ['localhost', 'attacker.example', 'connecthub-api-development.netlify.app.attacker.example', 'connecthub-api-development.netlify.app:4000']) {
    assert.throws(() => inspectRequest(request(host), env.API_ORIGIN), /Host not allowed/);
  }
});

test('hosted authentication permits only the approved managed development services', () => {
  assert.equal(parseConfig(env).AUTH_HOSTING, 'netlify');
  assert.equal(parseConfig({ ...env, AWS_REGION: 'us-east-2' }).AWS_REGION, 'us-east-2');
  for (const change of [{ APP_MODE: 'local' }, { APP_MODE: 'live-test' }, { APP_MODE: 'production' },
    { AUTH_HOSTING: 'loopback' }, { AUTH_DATABASE_PROVIDER: 'local' }, { BILLING_ENABLED: 'true' },
    { GITHUB_APP_CLIENT_SECRET: 'synthetic' }, { SERVER_VAULT_KEYRING: '{}' },
    { WEB_ORIGIN: 'https://connecthub-development.netlify.app.attacker.example' },
    { REDIS_URL: env.REDIS_URL.replace('rediss:', 'redis:') }, { REDIS_URL: env.REDIS_URL + '?rejectUnauthorized=false' },
    { REDIS_URL: env.REDIS_URL.replace('upstash.io', 'upstash.io.attacker.example') },
    { REDIS_URL: env.REDIS_URL.replace(':synthetic@', ':@') }, { REDIS_URL: env.REDIS_URL.replace('/0', '/1') }]) {
    assert.throws(() => parseConfig({ ...env, ...change }), ConfigurationError);
  }
});

test('web hosting accepts only its own authentication configuration, never API secrets', () => {
  const web = Object.fromEntries(Object.entries(env).filter(([key]) => !['DATABASE_URL', 'REDIS_URL'].includes(key)));
  assert.doesNotThrow(() => checkNetlify(web, 'web'));
  for (const key of ['DATABASE_URL', 'REDIS_URL', 'SERVER_VAULT_KEYRING', 'GITHUB_APP_CLIENT_SECRET']) {
    assert.throws(() => checkNetlify({ ...web, [key]: 'synthetic' }, 'web'), /Server-only variable forbidden/);
  }
  assert.throws(() => checkNetlify({ ...web, CLERK_SECRET_KEY: 'sk_live_synthetic' }, 'web'));
  assert.throws(() => checkNetlify({ ...web, WEB_ORIGIN: web.WEB_ORIGIN + '/unexpected' }, 'web'));
});

test('Netlify adapter never starts fixture or production applications and suppresses startup secrets', async () => {
  let started = false;
  const start = (async () => { started = true; throw new Error('synthetic-secret'); }) as Parameters<typeof netlifyHandler>[1];
  for (const APP_MODE of ['local', 'live-test', 'production']) {
    const response = await netlifyHandler(() => ({ ...env, APP_MODE }), start)({}, {}) as { statusCode: number; body: string };
    assert.equal(response.statusCode, 503); assert.equal(started, false);
  }
  const result = await netlifyHandler(() => env, start)({}, {}) as { statusCode: number; body: string };
  assert.equal(started, true); assert.equal(result.statusCode, 503); assert.ok(!result.body.includes('synthetic-secret'));
});

test('Lambda adapter preserves request fields and reuses infrastructure across warm invocations', async () => {
  let closed = 0;
  let started = 0;
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    res.setHeader('cache-control', 'no-store');
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ url: req.url, body: Buffer.concat(chunks).toString(), authorization: req.headers.authorization, origin: req.headers.origin }));
  });
  const start = (async () => { started++; return { app: { getHttpServer: () => server }, close: async () => { closed++; } }; }) as unknown as Parameters<typeof netlifyHandler>[1];
  const raw = '{ "signed": true }\n';
  const invoke = netlifyHandler(() => env, start);
  const event = { httpMethod: 'POST', path: '/v1/example', headers: {
    authorization: 'Bearer synthetic', origin: env.WEB_ORIGIN, 'content-type': 'application/json' },
    queryStringParameters: { limit: '2' }, body: Buffer.from(raw).toString('base64'), isBase64Encoded: true };
  const response = await invoke(event, {}) as { statusCode: number; body: string };
  assert.equal(response.statusCode, 200);
  assert.deepEqual(JSON.parse(response.body), { url: '/v1/example?limit=2', body: raw, authorization: 'Bearer synthetic', origin: env.WEB_ORIGIN });
  const next = await invoke({ ...event, headers: { ...event.headers, authorization: 'Bearer second' } }, {}) as { statusCode: number; body: string };
  assert.equal(JSON.parse(next.body).authorization, 'Bearer second');
  assert.equal(started, 1); assert.equal(closed, 0); assert.equal(server.listening, false);
});

test('Lambda bridge preserves headers through the actual MCP SDK Node/Web transport', async () => {
  const server = createServer(async (req, res) => {
    try {
      inspectRequest(req, env.API_ORIGIN);
      const body = await readBody(req);
      const mcp = new McpServer({ name: 'lambda-header-regression', version: '1.0.0' });
      const transport = new StreamableHTTPServerTransport({ enableJsonResponse: true });
      res.once('close', () => { void transport.close(); void mcp.close(); });
      await mcp.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch { res.statusCode = 400; res.end(); }
  });
  const start = (async () => ({ app: { getHttpServer: () => server }, close: async () => {} })) as unknown as Parameters<typeof netlifyHandler>[1];
  const invoke = netlifyHandler(() => env, start);
  const event = { httpMethod: 'POST', path: '/mcp', headers: { host: new URL(env.API_ORIGIN).host,
    'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } } }) };
  const result = await invoke(event, {}) as { statusCode: number; body: string };
  assert.equal(result.statusCode, 200);
  assert.equal(JSON.parse(result.body).result.serverInfo.name, 'lambda-header-regression');
  const duplicate = await invoke({ ...event, multiValueHeaders: { 'content-type': ['application/json', 'text/plain'] } }, {}) as { statusCode: number };
  assert.equal(duplicate.statusCode, 400);
});

test('warm startup failures are not cached and a later request retries safely', async () => {
  let starts = 0;
  const server = createServer((_req, res) => { res.end('ready'); });
  const start = (async () => {
    if (++starts === 1) throw new Error('synthetic startup unavailable');
    return { app: { getHttpServer: () => server }, close: async () => {} };
  }) as unknown as Parameters<typeof netlifyHandler>[1];
  const invoke = netlifyHandler(() => env, start);
  const event = { httpMethod: 'GET', path: '/health/ready', headers: {}, body: '' };
  assert.equal((await invoke(event, {}) as { statusCode: number }).statusCode, 503);
  assert.equal((await invoke(event, {}) as { statusCode: number }).statusCode, 200);
  assert.equal((await invoke(event, {}) as { statusCode: number }).statusCode, 200);
  assert.equal(starts, 2);
});
