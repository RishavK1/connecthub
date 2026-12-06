import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { boundedHttp, retryDelay } from '../../packages/integration-core/src/http.ts';

test('reused HTTP clients get a fresh deadline for each request, while explicit invocation deadlines stay fixed', async t => {
  let calls = 0;
  const server = createServer((_req, res) => { calls++; res.setHeader('Content-Type', 'application/json'); res.end('{"active":true}'); });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  const origin = `http://127.0.0.1:${address.port}`;
  const options = { base: origin, allowedHosts: [], token: '', fixture: { mode: 'local' as const, exactOrigin: origin } };
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const reused = boundedHttp(options);
  const fixed = boundedHttp({ ...options, deadline: now + 15000 });
  try {
    await reused.request({ method: 'GET', path: '/sessions/current', safeRead: true });
    now += 16000;
    assert.deepEqual((await reused.request({ method: 'GET', path: '/sessions/current', safeRead: true })).data, { active: true });
    now += 60000;
    await reused.request({ method: 'GET', path: '/sessions/current', safeRead: true });
    await assert.rejects(() => fixed.request({ method: 'GET', path: '/sessions/current', safeRead: true }), /deadline exceeded/);
    assert.equal(calls, 3, 'Expired explicit deadlines must not issue a request');
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test('Retry-After honors long delays and HTTP dates, rather than immediately retrying a throttled provider', () => {
  assert.equal(retryDelay('120'), 120_000);
  assert.equal(retryDelay('0'), 0);
  assert.equal(retryDelay('Sat, 05 Dec 2026 12:01:00 GMT', Date.parse('2026-12-05T12:00:00Z')), 60_000);
  assert.equal(retryDelay('Sat, 05 Dec 2026 11:59:00 GMT', Date.parse('2026-12-05T12:00:00Z')), 0);
  assert.equal(retryDelay(undefined), 100);
  assert.equal(retryDelay('invalid'), 100);
});

test('trusted OAuth form encoding rejects ambiguous JSON/form bodies and bounds fields before I/O', async () => {
  const client = boundedHttp({ base: 'http://127.0.0.1:1', allowedHosts: [], token: '', fixture: { mode: 'local', exactOrigin: 'http://127.0.0.1:1' } });
  await assert.rejects(() => client.request({ method: 'POST', path: '/token', safeRead: false, body: {}, form: { token: 'fixture' } }), { code: 'INVALID_INPUT' });
  await assert.rejects(() => client.request({ method: 'POST', path: '/token', safeRead: false, form: { token: 'x'.repeat(16385) } }), { code: 'INVALID_INPUT' });
  await assert.rejects(() => client.request({ method: 'POST', path: '/token', safeRead: false, form: Object.fromEntries(Array.from({ length: 21 }, (_, i) => [`key${i}`, 'value'])) }), { code: 'INVALID_INPUT' });
});

test('bounded transport denies traversal before URL normalization or outbound I/O', async () => {
  const client = boundedHttp({ base: 'http://127.0.0.1:1', allowedHosts: [], token: '', fixture: { mode: 'local', exactOrigin: 'http://127.0.0.1:1' } });
  for (const path of ['/safe/../user', '/safe/./user', '//evil.example/user', '/%2e%2e/user', '/safe\\user', '/safe#secret', '/safe\r\nx:y']) {
    await assert.rejects(() => client.request({ method: 'GET', path, safeRead: true }), { code: 'INVALID_INPUT' });
  }
});

test('HTTP failure matrix: redirect, response caps/type/encoding, malformed/truncated bodies, deadline, throttling and write no-retry', async () => {
  const calls: string[] = [];
  const server = createServer((req, res) => {
    const path = req.url!;
    calls.push(path);
    res.setHeader('Content-Type', 'application/json');
    if (path === '/redirect') { res.writeHead(302, { Location: '/destination' }).end('{}'); }
    else if (path === '/large-header') { res.writeHead(200, { 'Content-Length': '1048577' }); res.end(); }
    else if (path === '/large-stream') { res.write('{}' + ' '.repeat(1_048_576)); res.end(); }
    else if (path === '/compressed') { res.setHeader('Content-Encoding', 'gzip'); res.end('{}'); }
    else if (path === '/html') { res.setHeader('Content-Type', 'text/html'); res.end('<html>secret upstream error</html>'); }
    else if (path === '/malformed') res.end('{"secret":"upstream",');
    else if (path === '/truncated') { res.writeHead(200, { 'Content-Length': '100' }); res.flushHeaders(); res.write('{"partial":'); res.destroy(); }
    else if (path === '/timeout') { /* Request closes via the client deadline; no persistent timer. */ }
    else if (path === '/throttled') { res.writeHead(429, { 'Retry-After': '120' }).end('{}'); }
    else if (path === '/expired') res.writeHead(401).end('{}');
    else if (path === '/scope') res.writeHead(403).end('{}');
    else if (path === '/failure') res.writeHead(503).end('{}');
    else res.end('{}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  const origin = `http://127.0.0.1:${address.port}`;
  const client = (budget = 1000) => boundedHttp({ base: origin, allowedHosts: [], token: 'fixture-only-secret', deadline: Date.now() + budget, fixture: { mode: 'local', exactOrigin: origin } });
  try {
    for (const path of ['/redirect', '/large-header', '/large-stream', '/compressed', '/html', '/malformed', '/truncated']) {
      await assert.rejects(() => client().request({ method: 'GET', path, safeRead: true }), (error: unknown) => {
        assert.ok(error && typeof error === 'object' && 'code' in error && error.code === 'PROVIDER_ERROR');
        assert.ok(!String(error).includes('fixture-only-secret') && !String(error).includes('secret upstream'));
        return true;
      });
    }
    assert.ok(!calls.includes('/destination'));
    await assert.rejects(() => client(30).request({ method: 'GET', path: '/timeout', safeRead: true }), { code: 'PROVIDER_ERROR' });
    await assert.rejects(() => client().request({ method: 'GET', path: '/throttled', safeRead: true }), { code: 'RATE_LIMITED' });
    assert.equal(calls.filter(path => path === '/throttled').length, 1);
    await assert.rejects(() => client().request({ method: 'GET', path: '/expired', safeRead: true }), { code: 'RECONNECT_REQUIRED' });
    await assert.rejects(() => client().request({ method: 'GET', path: '/scope', safeRead: true }), { code: 'PERMISSION_REQUIRED' });
    await assert.rejects(() => client().request({ method: 'POST', path: '/failure', safeRead: false, body: { text: 'fixture' } }), { code: 'PROVIDER_ERROR' });
    assert.equal(calls.filter(path => path === '/failure').length, 1);
    await assert.rejects(() => client().request({ method: 'GET', path: '/failure', safeRead: true }), { code: 'PROVIDER_ERROR' });
    assert.equal(calls.filter(path => path === '/failure').length, 3);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
