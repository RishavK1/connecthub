import { randomBytes } from 'node:crypto';
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { databaseBootstrapSql, scramVerifier } from '../packages/database/src/roles.ts';
import { parseConfig } from '../packages/config/src/index.ts';
const [ref, host] = process.argv.slice(2);
if (!/^[a-z]{20}$/.test(ref || '') || !/^aws-\d+-ap-south-1\.pooler\.supabase\.com$/.test(host || '') || process.env.APP_MODE !== 'auth-test') throw new Error('Reviewed Mumbai project, dashboard-confirmed pooler and Clerk development profile required');
if (existsSync('.env.supabase') || existsSync('.env.database')) throw new Error('Managed profile exists; preserve its credentials. No password was rotated.');
const defaults = parseEnv(readFileSync('.env.example','utf8'));
const runtimePassword = randomBytes(32).toString('base64url');
const migrationPassword = randomBytes(32).toString('base64url');
function connection(role, password) {
  const url = new URL(`postgresql://${host}:5432/postgres`);
  url.username = `${role}.${ref}`; url.password = password;
  url.searchParams.set('sslmode','verify-full');
  if (!existsSync('infra/aws/supabase-root-2021.crt')) throw new Error('Official Supabase CA certificate must be verified before preparation');
  url.searchParams.set('sslrootcert','infra/aws/supabase-root-2021.crt');
  return url.toString();
}
const values = { ...defaults, APP_MODE:'auth-test', AUTH_DATABASE_PROVIDER:'supabase', DATABASE_SCHEMA:'connecthub', SUPABASE_PROJECT_REF:ref,
  DATABASE_URL:connection('connecthub_app',runtimePassword), REDIS_URL:'redis://localhost:16379/1',
  NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY:process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY || '',
  CLERK_SECRET_KEY:process.env.CLERK_SECRET_KEY || '', CLERK_ISSUER:process.env.CLERK_ISSUER || '',
};
parseConfig(values);
const serialized = data => Object.entries(data).map(([key,value])=>`${key}=${JSON.stringify(value)}`).join('\n')+'\n';
writeFileSync('.env.supabase',serialized(values),{flag:'wx',mode:0o600});
writeFileSync('.env.database',serialized({DATABASE_MIGRATION_URL:connection('connecthub_migrator',migrationPassword),SUPABASE_PROJECT_REF:ref}),{flag:'wx',mode:0o600});
writeFileSync('.local/supabase-bootstrap.sql',databaseBootstrapSql({runtimeVerifier:scramVerifier(runtimePassword),migrationVerifier:scramVerifier(migrationPassword)}),{flag:'wx',mode:0o600});
console.log('Managed runtime/migration profiles created with separate generated passwords and owner-only permissions. Values suppressed. Bootstrap artifact contains SCRAM verifiers only.');
