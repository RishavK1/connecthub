import { readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { spawnSync } from 'node:child_process';
import { createPool } from '../packages/database/src/index.ts';
import { parseConfig } from '../packages/config/src/index.ts';

// Keys arrive in this ignored root profile through encrypted Clerk delivery.
// Never load or copy the demo .env, production settings, or provider secrets.
if (process.env.AUTH_DATABASE_PROVIDER === 'supabase') throw new Error('Managed database profile must not run Compose authentication setup.');
if (process.env.NODE_ENV === 'production' || (process.env.APP_MODE && process.env.APP_MODE !== 'auth-test')) {
  throw new Error('Authentication setup is for dedicated loopback development only.');
}
const defaults = parseEnv(readFileSync('.env.example', 'utf8'));
const inherited = Object.fromEntries(Object.keys(defaults).filter(key => process.env[key] !== undefined).map(key => [key, process.env[key]]));
const values = { ...defaults, APP_MODE: 'auth-test',
  DATABASE_URL: 'postgresql://connect:connect@localhost:15432/connecthub_clerk_dev',
  REDIS_URL: 'redis://localhost:16379/1',
  ...inherited,
};
const config = parseConfig(values);
// Validate actual inherited configuration too: never overwrite an unsafe profile.
parseConfig({ ...values, ...process.env, APP_MODE: 'auth-test' });
const admin = createPool(defaults.DATABASE_URL);
try {
  const found = await admin.query('SELECT 1 FROM pg_database WHERE datname=$1', ['connecthub_clerk_dev']);
  if (!found.rowCount) await admin.query('CREATE DATABASE connecthub_clerk_dev');
} catch {
  throw new Error('Local database unavailable. Start the existing Docker PostgreSQL/Redis services; no cloud resource was created.');
} finally { await admin.end(); }
writeFileSync('.env.clerk', Object.entries(values).map(([key, value]) => `${key}=${JSON.stringify(value)}`).join('\n') + '\n', { mode: 0o600 });
chmodSync('.env.clerk', 0o600);
for (const script of ['scripts/migrate.mjs', 'packages/database/src/seed.ts']) {
  const result = spawnSync(process.execPath, [script], { stdio: 'inherit', env: { ...process.env, ...values, APPROVE_MIGRATION: 'yes' } });
  if (result.status !== 0) throw new Error('Authentication database setup failed. Keys remain protected in .env.clerk.');
}
console.log('Clerk authentication development profile ready. No demo users, vault, external accounts or payment adapter.');
console.log(`Run pnpm dev:auth, then open ${config.WEB_ORIGIN}/sign-up.`);
