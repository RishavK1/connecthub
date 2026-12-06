import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeJson, inspectRequest } from '../../apps/api/src/http/input.ts';
import type { IncomingMessage } from 'node:http';
const bytes = (text: string) => Buffer.from(text);

for (const contentType of ['application/jsonp', 'application/json-evil', 'text/json', 'text/plain', 'application/json; charset=latin1', 'application/json; charset=utf-16', 'application/json, text/html', undefined]) {
  test(`JSON content type rejected: ${contentType ?? 'missing'}`, () => {
    assert.throws(() => decodeJson(bytes('{"name":"valid"}'), contentType), { code: 'INVALID_INPUT', status: 415 });
  });
}
for (const contentType of ['application/json', 'application/json; charset=utf-8', 'Application/JSON; Charset="UTF-8"']) {
  test(`JSON content type accepted: ${contentType}`, () => assert.deepEqual(decodeJson(bytes('{"name":"valid"}'), contentType), { name: 'valid' }));
}
for (const [name, input] of [
  ['malformed', '{"name":'], ['trailing data', '{}{}'],
  ['root prototype', '{"__proto__":{"admin":true}}'], ['nested constructor', '{"data":{"constructor":{"admin":true}}}'],
  ['nested prototype', '{"list":[{"prototype":{"admin":true}}]}'],
  ['deep structure', '['.repeat(22) + '0' + ']'.repeat(22)],
  ['too many elements', JSON.stringify(Array(10_001).fill(0))],
] as const) {
  test(`JSON rejects ${name}`, () => assert.throws(() => decodeJson(bytes(input), 'application/json'), { code: 'INVALID_INPUT', status: 400 }));
}
test('JSON rejects malformed UTF-8 instead of silently mutating values', () => {
  assert.throws(() => decodeJson(Buffer.from([0x22, 0xc3, 0x28, 0x22]), 'application/json'), { code: 'INVALID_INPUT' });
  assert.equal(({} as Record<string, unknown>).admin, undefined);
});

function request(url: string, host = 'localhost:4000', extra: string[] = []) {
  return { url, headers: { host }, rawHeaders: ['Host', host, ...extra] } as IncomingMessage;
}
for (const target of [
  'https://evil.example/v1/me', '//evil.example/v1/me', '/v1\\me', '/v1/me#fragment',
  '/v1/../health/live', '/v1/./me', '/v1/%2e%2e/me', '/v1/%2fme', '/v1/%5cme', '/v1/%00me',
  '/v1/me?q=one&q=two', '/v1/me?TOKEN=secret', '/v1/me?%61ccess_token=secret', '/v1/me?refresh_token=secret',
  '/v1/me?client_secret=secret', '/v1/me?api_key=secret',
]) {
  test(`request target rejected: ${target.replace(/secret/g, '[fixture]')}`, () => {
    assert.throws(() => inspectRequest(request(target), 'http://localhost:4000'), { code: 'INVALID_INPUT' });
  });
}
for (const host of ['evil.example', 'localhost.evil.example', 'user@localhost', 'localhost/path', 'localhost?query', 'localhost#fragment', 'localhost\\evil', '', 'localhost:bad']) {
  test(`host rejected: ${host || '(empty)'}`, () => assert.throws(() => inspectRequest(request('/v1/me', host), 'http://localhost:4000'), { code: 'FORBIDDEN' }));
}
for (const name of ['Authorization', 'Origin', 'Content-Type', 'Host']) {
  test(`duplicate ${name} rejected before routing`, () => {
    const extra = name === 'Host' ? ['host', 'localhost'] : [name, 'a', name.toLowerCase(), 'b'];
    assert.throws(() => inspectRequest(request('/v1/me', 'localhost', extra), 'http://localhost:4000'), { code: name === 'Authorization' ? 'UNAUTHENTICATED' : 'INVALID_INPUT' });
  });
}
test('legitimate local IPv4/IPv6 hosts and encoded query text remain supported', () => {
  for (const host of ['localhost:4000', '127.0.0.1:4000', '[::1]:4000']) {
    const url = inspectRequest(request('/v1/toolkits?q=read%20issues', host), 'http://localhost:4000');
    assert.equal(url.searchParams.get('q'), 'read issues');
  }
});
