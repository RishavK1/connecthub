import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseEnv } from 'node:util';
import { readFileSync } from 'node:fs';
import { parseConfig, publicConfig, ConfigurationError, plans } from '../../packages/config/src/index.ts';

const base = { ...parseEnv(readFileSync('.env.example', 'utf8')), LOCAL_SESSION_SECRET: '1'.repeat(64), LOCAL_VAULT_MASTER_KEY: '2'.repeat(64) };
test('local profile requires explicit mode and random-format local secrets', () => {
  assert.equal(parseConfig(base).APP_MODE, 'local');
  assert.throws(() => parseConfig({ ...base, APP_MODE: undefined }), ConfigurationError);
  assert.throws(() => parseConfig({ ...base, LOCAL_SESSION_SECRET: '' }), ConfigurationError);
});
test('configuration errors report names, never values', () => {
  const secret = 'credential-that-must-not-appear';
  try { parseConfig({ ...base, LOCAL_SESSION_SECRET: secret }); assert.fail(); }
  catch (error) {
    assert.ok(error instanceof ConfigurationError);
    assert.match(error.message, /LOCAL_SESSION_SECRET/);
    assert.ok(!error.message.includes(secret));
  }
});
test('nonlocal rejects local auth/vault and insecure origins', () => {
  for (const APP_MODE of ['production', 'live-test']) assert.throws(() => parseConfig({ ...base, APP_MODE }), ConfigurationError);
  assert.throws(() => parseConfig({ ...base, API_ORIGIN: 'http://169.254.169.254' }), ConfigurationError);
  assert.throws(() => parseConfig({ ...base, WEB_ORIGIN: 'http://localhost:3000/path' }), ConfigurationError);
  assert.throws(() => parseConfig({ ...base, RAZORPAY_MODE: 'live' }), ConfigurationError);
});
test('web config is an explicit three-field public allowlist', () => {
  assert.deepEqual(Object.keys(publicConfig(parseConfig(base))).sort(), ['NEXT_PUBLIC_API_ORIGIN', 'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY', 'NEXT_PUBLIC_RAZORPAY_KEY_ID']);
  assert.equal(JSON.stringify(publicConfig(parseConfig(base))).includes(base.LOCAL_SESSION_SECRET), false);
});
test('entitlements match the binding PRD', () => {
  assert.deepEqual(plans.free, { invocations: 1000, accounts: 5, projects: 1, keys: 2, concurrency: 3, rate: 30, historyDays: 7, amountPaise: 0 });
  assert.equal(plans.pro.amountPaise, 99900);
  assert.equal(plans.pro.invocations, 25000);
});
