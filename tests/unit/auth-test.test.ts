import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { parseConfig, ConfigurationError } from '../../packages/config/src/index.ts';
import { applicationRuntime, liveDependencies } from '../../apps/api/src/runtime.ts';
import type { Database } from '../../packages/database/src/index.ts';
import { webEnvironment } from '../../scripts/web-env.mjs';
const env = { ...parseEnv(readFileSync('.env.example', 'utf8')), APP_MODE: 'auth-test',
  DATABASE_URL: 'postgresql://synthetic:synthetic@localhost:15432/connecthub_clerk_dev', REDIS_URL: 'redis://localhost:16379/1',
  CLERK_SECRET_KEY: 'sk_test_synthetic', NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: 'pk_test_synthetic',
  CLERK_ISSUER: 'https://synthetic.clerk.accounts.dev' };
test('authentication test requires dedicated loopback data, development Clerk and no provider/vault/billing/demo credentials', () => {
  assert.equal(parseConfig(env).APP_MODE, 'auth-test');
  for (const change of [
    { API_BIND_HOST: '0.0.0.0' }, { WEB_ORIGIN: 'https://public.example.test' },
    { DATABASE_URL: 'postgresql://synthetic:synthetic@localhost:15432/connect' },
    { DATABASE_URL: 'postgresql://synthetic:synthetic@remote.example.test/connecthub_clerk_dev' },
    { DATABASE_URL: 'postgresql://synthetic:synthetic@localhost:15432/connecthub_clerk_dev?host=remote.example.test' },
    { DATABASE_URL: 'postgresql://synthetic:synthetic@localhost:5432/connecthub_clerk_dev' },
    { REDIS_URL: 'redis://localhost:16379' }, { CLERK_SECRET_KEY: '' }, { CLERK_SECRET_KEY: 'sk_live_synthetic' },
    { REDIS_URL: 'redis://localhost:6379/1' }, { REDIS_URL: 'https://localhost:16379/1' },
    { NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: 'pk_live_synthetic' }, { CLERK_ISSUER: 'http://synthetic.clerk.accounts.dev' },
    { LOCAL_SESSION_SECRET: '1'.repeat(64) }, { LOCAL_VAULT_MASTER_KEY: '2'.repeat(64) },
    { AWS_KMS_KEY_ID: 'synthetic' }, { BILLING_ENABLED: 'true' }, { RAZORPAY_KEY_SECRET: 'synthetic' },
    { GOOGLE_CLIENT_SECRET: 'synthetic' }, { GITHUB_APP_CLIENT_ID: 'synthetic' }, { SENTRY_DSN: 'synthetic' },
  ]) assert.throws(() => parseConfig({ ...env, ...change }), ConfigurationError);
  assert.throws(() => parseConfig({ ...env, APP_MODE: 'local' }), ConfigurationError);
  assert.throws(() => parseConfig({ ...env, APP_MODE: 'live-test' }), ConfigurationError);
});
test('authentication test never constructs KMS, provider or billing adapters; credential storage fails closed', async () => {
  const config = parseConfig(env);
  assert.throws(() => liveDependencies(config));
  const db = { query: async () => ({ rowCount: 0, rows: [] }) } as unknown as Database;
  const runtime = await applicationRuntime(config, db);
  assert.equal(runtime.providers, undefined);
  assert.equal(runtime.billingFixture, undefined);
  assert.deepEqual(runtime.bindings, []);
  await assert.rejects(() => runtime.vault.encrypt({ secret: 'synthetic' }, {
    credentialId: 'synthetic', workspaceId: 'synthetic', projectId: 'synthetic', provider: 'github', schemaVersion: 1,
  }), /Credential storage is disabled/);
  await assert.rejects(() => applicationRuntime(config, db, []), /Injected OAuth/);
  const contaminated = { query: async () => ({ rowCount: 1, rows: [{}] }) } as unknown as Database;
  await assert.rejects(() => applicationRuntime(config, contaminated), /dedicated database/);
  await runtime.close();
});
test('authentication test web process receives Clerk server key without database or other server secrets and refuses Vercel', () => {
  const web = webEnvironment(env);
  assert.equal(web.CLERK_SECRET_KEY, env.CLERK_SECRET_KEY);
  assert.equal(web.APP_MODE, 'auth-test');
  assert.equal('DATABASE_URL' in web, false);
  assert.equal('REDIS_URL' in web, false);
  assert.throws(() => webEnvironment({ ...env, VERCEL: '1' }), /Vercel requires/);
});
