import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseConfig } from '../../packages/config/src/index.ts';
import { applicationRuntime, liveDependencies, localResource } from '../../apps/api/src/runtime.ts';
import type { Database } from '../../packages/database/src/index.ts';
import { webEnvironment } from '../../scripts/web-env.mjs';

const env = {
  APP_MODE: 'live-test', WEB_ORIGIN: 'https://app.example.test', API_ORIGIN: 'https://api.example.test',
  NEXT_PUBLIC_API_ORIGIN: 'https://api.example.test', CLERK_MCP_RESOURCE_URL: 'https://api.example.test/mcp',
  DATABASE_URL: 'postgresql://synthetic:synthetic@db.example.test/connect?sslmode=verify-full', REDIS_URL: 'rediss://cache.example.test',
  CLERK_SECRET_KEY: 'synthetic-clerk-secret', CLERK_ISSUER: 'https://auth.example.test', NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: 'pk_test_synthetic',
  AWS_REGION: 'us-east-1', AWS_KMS_KEY_ID: 'arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789abc',
};
test('live runtime constructs managed dependencies without fixtures or network and disables absent optional providers/billing', async () => {
  const config = parseConfig(env);
  const live = liveDependencies(config);
  assert.deepEqual(live.bindings, []);
  assert.equal(live.adapter, undefined);
  let inspected = false;
  const db = { query: async () => { inspected = true; return { rowCount: 0, rows: [] }; } } as unknown as Database;
  const runtime = await applicationRuntime(config, db);
  assert.equal(runtime.source, 'live');
  assert.equal(runtime.providers, undefined);
  assert.equal(runtime.billingFixture, undefined);
  assert.equal(inspected, true);
  assert.throws(() => localResource(runtime.providers));
  await runtime.close();
});
test('live runtime rejects missing globals, fixture database contamination, injected bindings and payment-mode mismatch', async () => {
  const config = parseConfig(env);
  assert.throws(() => liveDependencies({ ...config, AWS_KMS_KEY_ID: '' }));
  const db = { query: async () => ({ rowCount: 1, rows: [{}] }) } as unknown as Database;
  await assert.rejects(() => applicationRuntime(config, db), /separate database/);
  await assert.rejects(() => applicationRuntime(config, db, []), /Injected OAuth/);
  assert.throws(() => liveDependencies({ ...config, BILLING_ENABLED: true, RAZORPAY_MODE: 'test',
    RAZORPAY_KEY_ID: 'rzp_live_synthetic', RAZORPAY_KEY_SECRET: 'x'.repeat(32), RAZORPAY_WEBHOOK_SECRET: 'y'.repeat(32), RAZORPAY_PRO_PLAN_ID: 'plan_12345678901234' }), /match/);
});
test('web process gets only the live Clerk server secret and public key, never provider/database/vault/payment secrets', () => {
  const parent = { ...env, GOOGLE_CLIENT_SECRET: 'provider-secret', LOCAL_VAULT_MASTER_KEY: 'vault-secret', RAZORPAY_KEY_SECRET: 'payment-secret' };
  const live = webEnvironment(parent);
  assert.equal(live.CLERK_SECRET_KEY, env.CLERK_SECRET_KEY);
  assert.equal(live.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY, env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY);
  for (const name of ['DATABASE_URL', 'REDIS_URL', 'GOOGLE_CLIENT_SECRET', 'LOCAL_VAULT_MASTER_KEY', 'RAZORPAY_KEY_SECRET']) assert.equal(name in live, false);
  const local = webEnvironment({ ...parent, APP_MODE: 'local' });
  assert.equal('CLERK_SECRET_KEY' in local, false);
  assert.equal(local.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY, '');
});
