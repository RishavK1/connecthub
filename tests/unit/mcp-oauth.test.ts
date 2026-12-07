import { test } from 'node:test';
import assert from 'node:assert/strict';
import { clerkMcpVerifier } from '../../apps/api/src/modules/mcp/oauth.ts';
import { authorizationServerDiscovery } from '../../apps/api/src/modules/mcp/discovery.ts';
import { AppError } from '../../packages/contracts/src/index.ts';
const config = { CLERK_SECRET_KEY: 'synthetic-secret', CLERK_ISSUER: 'https://issuer.example', CLERK_MCP_RESOURCE_URL: 'https://api.example/mcp' };
const base = () => ({ object: 'clerk_idp_oauth_access_token', id: 'oat_synthetic', subject: 'user_synthetic', client_id: 'client_synthetic', scopes: ['mcp:tools'], revoked: false, expired: false, expiration: Date.now() + 60000, aud: [config.CLERK_MCP_RESOURCE_URL] });
for (const [name, override, code] of [
  ['missing audience', { aud: undefined }, 'UNAUTHENTICATED'], ['foreign audience', { aud: ['https://other.example/mcp'] }, 'UNAUTHENTICATED'],
  ['mixed audience', { aud: [config.CLERK_MCP_RESOURCE_URL, 'https://other.example'] }, 'UNAUTHENTICATED'],
  ['expired time', { expiration: Date.now() - 1000 }, 'UNAUTHENTICATED'], ['expired flag', { expired: true }, 'UNAUTHENTICATED'],
  ['revoked', { revoked: true }, 'UNAUTHENTICATED'], ['session object', { object: 'session' }, 'UNAUTHENTICATED'],
  ['missing scope', { scopes: ['profile'] }, 'PERMISSION_REQUIRED'], ['machine subject', { subject: 'mch_synthetic' }, 'UNAUTHENTICATED'],
] as const) test(`Clerk MCP verifier rejects ${name}`, async () => {
  const verify = clerkMcpVerifier(config, { async request() { return { data: { ...base(), ...override }, headers: {} }; } });
  await assert.rejects(() => verify('oat_synthetic'), { code });
});
test('Clerk verification checks authoritative state every request and handles documented seconds/milliseconds without exposing token', async () => {
  let calls = 0; let revoked = false;
  const verify = clerkMcpVerifier(config, { async request(input) {
    calls++; assert.equal(input.path, '/v1/oauth_applications/access_tokens/verify'); assert.equal(input.method, 'POST'); assert.equal(input.safeRead, false);
    return { data: { ...base(), revoked, expiration: Math.floor(Date.now() / 1000) + 60 }, headers: {} };
  } });
  const verified = await verify('oat_synthetic');assert.equal(verified.subject, 'user_synthetic');assert.ok(!JSON.stringify(verified).includes('access_token'));
  revoked = true; await assert.rejects(() => verify('oat_synthetic'), { code: 'UNAUTHENTICATED' });assert.equal(calls, 2);
  for (const token of ['ch_mcp_wrong', 'ghu_wrong', 'plain', 'mt_wrong']) await assert.rejects(() => verify(token), { code: 'UNAUTHENTICATED' });
  assert.equal(calls, 2);
});
test('Clerk verification outages fail closed as503 rather than challenge away valid tokens', async () => {
  for (const code of ['PROVIDER_ERROR', 'RATE_LIMITED', 'UNAVAILABLE'] as const) {
    const verify = clerkMcpVerifier(config, { async request() { throw new AppError(code, 'Suppressed service failure', 503); } });
    await assert.rejects(() => verify('oat_synthetic'), { code: 'UNAVAILABLE', status: 503 });
  }
});

test('discovery uses exact issuer, same-origin endpoints and S256; never accepts poisoned metadata', async () => {
  const base = { issuer: config.CLERK_ISSUER, authorization_endpoint: config.CLERK_ISSUER + '/oauth/authorize', token_endpoint: config.CLERK_ISSUER + '/oauth/token', response_types_supported: ['code'], grant_types_supported: ['authorization_code'], code_challenge_methods_supported: ['S256'], scopes_supported: ['mcp:tools'], token_endpoint_auth_methods_supported: ['none'] };
  const good = authorizationServerDiscovery(config, { async request() { return { data: base, headers: {} }; } });
  assert.equal((await good()).issuer,config.CLERK_ISSUER);
  for (const override of [{issuer:'https://evil.example'}, {token_endpoint:'https://evil.example/token'}, {code_challenge_methods_supported:['plain']}]) {
    await assert.rejects(() => authorizationServerDiscovery(config, { async request() { return { data:{...base,...override}, headers:{} }; } })(), {code:'UNAVAILABLE'});
  }
});
test('session JWT and wrong issuer are rejected before calling Clerk', async () => {
  let calls=0;const verify=clerkMcpVerifier(config,{async request(){calls++;return {data:base(),headers:{}};}});
  const jwt=(typ:string,iss:string)=>[Buffer.from(JSON.stringify({typ})).toString('base64url'),Buffer.from(JSON.stringify({iss})).toString('base64url'),'synthetic'].join('.');
  await assert.rejects(()=>verify(jwt('JWT',config.CLERK_ISSUER)),{code:'UNAUTHENTICATED'});
  await assert.rejects(()=>verify(jwt('at+jwt','https://wrong.example')),{code:'UNAUTHENTICATED'});assert.equal(calls,0);
});
