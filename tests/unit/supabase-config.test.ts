import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { parseConfig, ConfigurationError } from '../../packages/config/src/index.ts';
const ref='abcdefghijklmnopqrst';
const env={...parseEnv(readFileSync('.env.example','utf8')),APP_MODE:'auth-test',AUTH_DATABASE_PROVIDER:'supabase',DATABASE_SCHEMA:'connecthub',SUPABASE_PROJECT_REF:ref,
 DATABASE_URL:`postgresql://connecthub_app.${ref}:synthetic@aws-1-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=verify-full`,REDIS_URL:'redis://localhost:16379/1',CLERK_SECRET_KEY:'sk_test_synthetic',NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY:'pk_test_synthetic',CLERK_ISSUER:'https://synthetic.clerk.accounts.dev'};
test('approved Supabase development profile requires dedicated project, restricted login, private schema, exact TLS/session settings and no other enabled services',()=>{
 assert.equal(parseConfig(env).AUTH_DATABASE_PROVIDER,'supabase');
 for(const change of [{APP_MODE:'local'},{APP_MODE:'live-test'},{DATABASE_SCHEMA:'public'},{SUPABASE_PROJECT_REF:''},{BILLING_ENABLED:'true'},{LOCAL_SESSION_SECRET:'f'.repeat(64)},{AWS_KMS_KEY_ID:'synthetic'},
 {DATABASE_URL:env.DATABASE_URL.replace('verify-full','require')},{DATABASE_URL:env.DATABASE_URL+'&host=attacker.example'}, {DATABASE_URL:env.DATABASE_URL+'&sslmode=disable'}, {DATABASE_URL:env.DATABASE_URL.replace(':5432',':6543')},{DATABASE_URL:env.DATABASE_URL.replace('connecthub_app.','postgres.')},{DATABASE_URL:env.DATABASE_URL.replace('pooler.supabase.com','pooler.supabase.com.attacker.example')}]) assert.throws(()=>parseConfig({...env,...change}),ConfigurationError);
});
