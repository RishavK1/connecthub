import { statSync, writeFileSync, mkdirSync } from 'node:fs';
import { parseConfig } from '../packages/config/src/index.ts';
import { issueLocalSession } from '../apps/api/src/modules/identity/local.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'auth-test') throw new Error('Requires explicit authentication test profile.');
const profile = config.AUTH_DATABASE_PROVIDER === 'supabase' ? '.env.supabase' : '.env.clerk';
if ((statSync(profile).mode & 0o077) !== 0) throw new Error('Environment profile must be owner-only (chmod 600).');
const checks = [];
async function check(name, run) {
  try { if (!await run()) throw new Error(); checks.push({ name, status: 'pass' }); console.log(`${name}: PASS`); }
  catch { checks.push({ name, status: 'fail' }); console.error(`${name}: FAIL (values suppressed)`); process.exitCode = 1; }
}
const request = (url, init = {}) => fetch(url, { redirect: 'manual', ...init, signal: AbortSignal.timeout(15000) });
await check('Clerk public signing keys', async () => {
  const response = await request(`${config.CLERK_ISSUER}/.well-known/jwks.json`);
  const body = await response.json();
  return response.ok && Array.isArray(body.keys) && body.keys.some(key => key.kty === 'RSA' && key.use === 'sig');
});
await check('Clerk Backend API credentials (read only)', async () => {
  const response = await request('https://api.clerk.com/v1/users/count', { headers: { Authorization: `Bearer ${config.CLERK_SECRET_KEY}` } });
  return response.ok;
});
await check('API readiness', async () => (await request(`${config.API_ORIGIN}/health/ready`)).ok);
for (const page of ['sign-in', 'sign-up']) await check(`Clerk ${page} page`, async () => {
  const response = await request(`${config.WEB_ORIGIN}/${page}`);
  return response.ok && (await response.text()).includes('clerk.browser.js');
});
await check('Signed-out dashboard redirect', async () => {
  const response = await request(`${config.WEB_ORIGIN}/app`);
  const location = new URL(response.headers.get('location') || '/', config.WEB_ORIGIN);
  return response.status === 307 && location.origin === config.WEB_ORIGIN && location.pathname === '/sign-in';
});
await check('Missing bearer denied', async () => (await request(`${config.API_ORIGIN}/v1/me`)).status === 401);
await check('Demo JWT denied by real-auth API', async () => {
  const synthetic = issueLocalSession('alice', 'f'.repeat(64));
  return (await request(`${config.API_ORIGIN}/v1/me`, { headers: { Authorization: `Bearer ${synthetic}` } })).status === 401;
});
await check('Demo sign-in unavailable', async () => (await request(`${config.API_ORIGIN}/v1/local/sign-in`, {
  method: 'POST', headers: { Origin: config.WEB_ORIGIN, 'Content-Type': 'application/json' }, body: JSON.stringify({ identity: 'alice' }),
})).status === 404);
await check('MCP disabled during authentication testing', async () => (await request(`${config.API_ORIGIN}/mcp`)).status === 503);
mkdirSync('.local', { recursive: true, mode: 0o700 });
writeFileSync('.local/clerk-readiness.json', JSON.stringify({ checkedAt: new Date().toISOString(), profile: 'auth-test', checks,
  loginAndLogout: 'pending_owner_browser_verification', externalAccountsAndPayments: 'disabled' }, null, 2), { mode: 0o600 });
console.log('This checks real Clerk configuration and signed-out boundaries; successful user login/logout is not inferred. No user, session, consent, external account or payment was created.');
