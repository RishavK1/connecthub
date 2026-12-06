import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { verifyToken } from '@clerk/backend';
import { clerkDashboardVerifier } from '../../apps/api/src/modules/identity/clerk.ts';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwtKey = publicKey.export({ type: 'spki', format: 'pem' }).toString();
const config = { CLERK_SECRET_KEY: 'synthetic-never-live', CLERK_ISSUER: 'https://auth.example.test', WEB_ORIGIN: 'https://app.example.test' };
function token(overrides: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  // Category required by the installed Clerk 3.36 session verifier contract.
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'synthetic', cat: 'cl_B7d4PD111AAA' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ iss: config.CLERK_ISSUER, azp: config.WEB_ORIGIN,
    sub: 'user_synthetic', sid: 'sess_synthetic', iat: now, nbf: now - 5, exp: now + 60, ...overrides })).toString('base64url');
  return `${header}.${payload}.${createSign('RSA-SHA256').update(`${header}.${payload}`).sign(privateKey).toString('base64url')}`;
}
test('Clerk dashboard verifier checks actual SDK signatures/expiry and authoritative session status, never accepts MCP or local identity tokens', async () => {
  await verifyToken(token(), { jwtKey, authorizedParties: [config.WEB_ORIGIN] });
  let status = 'active';
  let requests = 0;
  let unavailable = false;
  const verify = clerkDashboardVerifier(config, {
    verify: (value, options) => verifyToken(value, { ...options, jwtKey }),
    sessions: { async request(input) {
      requests++;
      assert.equal(input.path, '/v1/sessions/sess_synthetic');
      assert.equal(input.safeRead, true);
      if (unavailable) throw new Error('must remain sanitized');
      return { data: { id: 'sess_synthetic', user_id: 'user_synthetic', status, expire_at: Date.now() + 60000 }, headers: {} };
    } },
  });
  assert.equal((await verify(token())).subject, 'user_synthetic');
  for (const claims of [{ exp: 1 }, { iss: 'https://other.example.test' }, { azp: 'https://other.example.test' }, { sub: 'local:alice' }, { sid: undefined }, { sid: '../sessions/other' }]) {
    await assert.rejects(() => verify(token(claims)), { code: 'UNAUTHENTICATED' });
  }
  const signed = token();
  const segments = signed.split('.');
  const changed = Buffer.from(JSON.stringify({ sub: 'user_forged' })).toString('base64url');
  await assert.rejects(() => verify(`${segments[0]}.${changed}.${segments[2]}`), { code: 'UNAUTHENTICATED' });
  await assert.rejects(() => verify('ch_mcp_not-a-session'), { code: 'UNAUTHENTICATED' });
  assert.equal(requests, 1, 'Invalid tokens must fail before session API lookup');
  status = 'revoked';
  await assert.rejects(() => verify(signed), { code: 'UNAUTHENTICATED' });
  unavailable = true;
  await assert.rejects(() => verify(signed), { code: 'UNAVAILABLE', message: 'Session verification unavailable. Retry after service recovery.' });
});
