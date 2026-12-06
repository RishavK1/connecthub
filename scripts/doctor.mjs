import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { loadRootEnv } from './root-env.mjs';
import { ConfigurationError, parseConfig } from '../packages/config/src/index.ts';
import { resources } from '../apps/api/src/resources.ts';
const profile = process.env.AUTH_DATABASE_PROVIDER === 'supabase' ? '.env.supabase' : process.env.APP_MODE === 'auth-test' ? '.env.clerk' : '.env';
if (!existsSync(profile)) {
  console.error(`Missing ${profile}. Follow docs/SETUP.md. Never paste secrets in chat.`);
  process.exit(1);
}
loadRootEnv(profile);
let config;
try { config = parseConfig(process.env); }
catch (error) {
  console.error(error instanceof ConfigurationError ? error.message : 'Invalid configuration. Values suppressed.');
  process.exit(1);
}
console.log(`Profile: ${config.APP_MODE}`);
if (config.APP_MODE === 'auth-test') console.log(`Real Clerk with ${config.AUTH_DATABASE_PROVIDER === 'supabase' ? 'managed Supabase PostgreSQL' : 'dedicated local PostgreSQL'}. Providers, MCP, credential storage and payments disabled.`);
console.log(Number(process.versions.node.split('.')[0]) === 24 ? 'Node 24 target: PASS' : 'Node 24 target: NOT VERIFIED (host runtime differs)');
const deps = resources(config);
const checks = [
  ['PostgreSQL', async () => {
    const version = await deps.db.query('SHOW server_version_num');
    if (!String(version.rows[0].server_version_num).startsWith('17')) throw new Error();
  }],
  ['Redis', async () => { await deps.redis.connect(); if (!(await deps.redis.info('server')).includes('redis_version:7.4.')) throw new Error(); }],
  ['Migrations', async () => {
    const rows = (await deps.db.query('SELECT name,digest FROM schema_migrations')).rows;
    for (const name of readdirSync('packages/database/prisma/migrations')) {
      const digest = createHash('sha256').update(readFileSync(`packages/database/prisma/migrations/${name}/migration.sql`)).digest('hex');
      if (!rows.some(row => row.name === name && row.digest === digest)) throw new Error();
    }
  }],
];
let failed = false;
for (const [name, check] of checks) {
  try { await check(); console.log(`${name}: PASS`); } catch { console.log(`${name}: FAIL (check local service/setup; values suppressed)`); failed = true; }
}
for (const prefix of ['GITHUB_APP', 'NOTION', 'LINEAR', 'SLACK', 'GOOGLE', 'HUBSPOT']) {
  const names = [`${prefix}_CLIENT_ID`, `${prefix}_CLIENT_SECRET`, ...(prefix === 'NOTION' ? ['NOTION_VERIFIED_CAPABILITIES'] : [])];
  const missing = names.filter(name => !process.env[name]);
  console.log(`${prefix}: ${missing.length ? `disabled; missing optional ${missing.join(', ')}` : 'configuration present, not live verified'}`);
}
const cloud = [
  ['Clerk', ['CLERK_SECRET_KEY', 'CLERK_ISSUER', 'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY']],
  ...(config.VAULT_BACKEND === 'kms' && config.APP_MODE !== 'auth-test' && config.APP_MODE !== 'local' ? [['AWS KMS', ['AWS_REGION', 'AWS_KMS_KEY_ID']]] : []),
];
for (const [name, names] of cloud) {
  const missing = names.filter(key => !process.env[key]);
  console.log(`${name}: ${missing.length ? `configuration incomplete; missing ${missing.join(', ')}` : 'configuration present, not live verified'}`);
}
console.log(`Credential vault: ${config.APP_MODE === 'local' ? 'local fixtures only' : config.APP_MODE === 'auth-test' ? 'disabled in authentication-only profile' : config.VAULT_BACKEND === 'server' ? 'server keyring configured; no KMS subscription; deployment/recovery not inferred' : 'KMS selected; live encryption not inferred'}`);
const razorpayNames = ['RAZORPAY_KEY_ID', 'RAZORPAY_KEY_SECRET', 'RAZORPAY_WEBHOOK_SECRET', 'RAZORPAY_PRO_PLAN_ID'];
console.log(`Razorpay: ${config.BILLING_ENABLED ? (razorpayNames.every(name => process.env[name]) ? 'enabled configuration; live verification not inferred' : 'enabled but incomplete configuration') : 'disabled'}`);
console.log(`Billing master switch: ${config.BILLING_ENABLED ? 'enabled' : 'disabled'} (mode ${config.APP_MODE})`);
for (const [name, origin] of [['API', config.API_ORIGIN], ['Web', config.WEB_ORIGIN]]) {
  try {
    const response = await fetch(`${origin}${name === 'API' ? '/health/ready' : '/'}`, { signal: AbortSignal.timeout(2000), redirect: 'error' });
    console.log(`${name} HTTP: ${response.ok ? 'PASS' : 'not ready'}`);
  } catch { console.log(`${name} HTTP: not running (run pnpm dev)`); }
}
console.log(config.APP_MODE === 'live-test' ? 'Private live-test runtime is implemented; configuration presence does not verify login, KMS, providers or payments. Public production remains gated.' : 'Public production gates remain closed. Diagnostics do not authorize provider consent or payment.');
await deps.close();
if (failed) process.exitCode = 1;
