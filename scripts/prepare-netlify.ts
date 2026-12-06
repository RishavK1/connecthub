import { readFileSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { parseConfig } from '../packages/config/src/index.ts';

// Copies only the existing approved development identity/database configuration.
// No network calls, database writes, account provisioning or secret output.
const source = parseEnv(readFileSync('.env.supabase', 'utf8'));
if ((statSync('.env.supabase').mode & 0o077) !== 0) throw new Error('Source environment must be owner-only');
const config = parseConfig(source);
if (config.APP_MODE !== 'auth-test' || config.AUTH_HOSTING !== 'loopback' || config.AUTH_DATABASE_PROVIDER !== 'supabase') throw new Error('Reviewed local Supabase authentication profile required');
const shared = { APP_MODE: 'auth-test', AUTH_HOSTING: 'netlify', APP_NAME: config.APP_NAME,
  WEB_ORIGIN: 'https://connecthub-development.netlify.app', NEXT_PUBLIC_API_ORIGIN: 'https://connecthub-api-development.netlify.app',
  NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: config.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY, CLERK_SECRET_KEY: config.CLERK_SECRET_KEY };
const api = { ...shared, API_ORIGIN: shared.NEXT_PUBLIC_API_ORIGIN, CLERK_ISSUER: config.CLERK_ISSUER,
  CLERK_MCP_RESOURCE_URL: `${shared.NEXT_PUBLIC_API_ORIGIN}/mcp`, AUTH_DATABASE_PROVIDER: 'supabase',
  DATABASE_SCHEMA: 'connecthub', SUPABASE_PROJECT_REF: config.SUPABASE_PROJECT_REF, DATABASE_URL: config.DATABASE_URL,
  REDIS_URL: '', BILLING_ENABLED: 'false' };
for (const [path, values] of [['.env.netlify-api', api], ['.env.netlify-web', shared]] as const) {
  if (existsSync(path)) {
    if ((statSync(path).mode & 0o077) !== 0) throw new Error('Hosted environment must be owner-only');
    console.log(`${path}: preserved existing configuration`);
    continue;
  }
  writeFileSync(path, '# Development only. Never commit or paste these values in chat.\n' + Object.entries(values).map(([key, value]) => `${key}=${JSON.stringify(value)}`).join('\n') + '\n', { mode: 0o600, flag: 'wx' });
  console.log(`${path}: created with owner-only permissions`);
}
console.log('Pending REDIS_URL in .env.netlify-api; dedicated free TLS cache required. No cloud settings were changed.');
