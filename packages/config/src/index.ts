import { z } from 'zod';

export const plans = Object.freeze({
  free: { invocations: 1_000, accounts: 5, projects: 1, keys: 2, concurrency: 3, rate: 30, historyDays: 7, amountPaise: 0 },
  pro: { invocations: 25_000, accounts: 30, projects: 5, keys: 10, concurrency: 10, rate: 120, historyDays: 30, amountPaise: 99_900 },
});
export type Plan = keyof typeof plans;
const optional = z.string().default('');
const origin = z.string().url().refine(value => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash;
}, 'Must be an origin without credentials, path, query or fragment');
const serverKeysSchema = z.record(z.string().regex(/^server-[a-z0-9][a-z0-9-]{1,24}$/), z.string().regex(/^[a-f0-9]{64}$/)).refine(keys => Object.keys(keys).length >= 1 && Object.keys(keys).length <= 4);
export function serverVaultKeys(raw: string, activeId: string): Record<string, string> {
  try {
    const keys = serverKeysSchema.parse(JSON.parse(raw));
    if (!Object.hasOwn(keys, activeId) || new Set(Object.values(keys)).size !== Object.keys(keys).length) throw new Error();
    return keys;
  } catch { throw new Error('Invalid server vault keyring configuration; values suppressed'); }
}
const envSchema = z.object({
  APP_MODE: z.enum(['local', 'auth-test', 'live-test', 'production']),
  AUTH_HOSTING: z.enum(['loopback', 'netlify']).default('loopback'),
  DEVELOPMENT_ACCESS: z.enum(['none', 'github-read-only']).default('none'),
  DEVELOPMENT_OWNER_SUBJECTS: optional,
  APP_NAME: z.string().trim().min(1).max(64).default('ConnectHub'),
  WEB_ORIGIN: origin,
  API_ORIGIN: origin,
  API_BIND_HOST: z.enum(['127.0.0.1', '0.0.0.0']).default('127.0.0.1'),
  NEXT_PUBLIC_API_ORIGIN: origin,
  NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: optional,
  CLERK_SECRET_KEY: optional,
  CLERK_ISSUER: optional,
  CLERK_MCP_RESOURCE_URL: z.string().url(),
  MCP_OAUTH_ENABLED: z.enum(['true', 'false']).default('false').transform(value => value === 'true'),
  MCP_OAUTH_CLIENT_IDS: optional,
  DATABASE_URL: z.string().url(),
  AUTH_DATABASE_PROVIDER: z.enum(['local', 'supabase']).default('local'),
  DATABASE_SCHEMA: z.enum(['public', 'connecthub']).default('public'),
  SUPABASE_PROJECT_REF: optional,
  REDIS_URL: z.string().url(),
  LOCAL_SESSION_SECRET: optional,
  LOCAL_VAULT_MASTER_KEY: optional,
  LOCAL_VAULT_KEY_ID: z.string().regex(/^[a-z0-9][a-z0-9-]{2,31}$/).default('local-v1'),
  VAULT_BACKEND: z.enum(['kms', 'server']).default('kms'),
  SERVER_VAULT_KEYRING: optional,
  SERVER_VAULT_ACTIVE_KEY_ID: optional,
  AWS_REGION: optional,
  AWS_KMS_KEY_ID: optional,
  RAZORPAY_MODE: z.enum(['test', 'live']).default('test'),
  RAZORPAY_KEY_ID: optional,
  RAZORPAY_KEY_SECRET: optional,
  RAZORPAY_WEBHOOK_SECRET: optional,
  RAZORPAY_PRO_PLAN_ID: optional,
  NEXT_PUBLIC_RAZORPAY_KEY_ID: optional,
  BILLING_ENABLED: z.enum(['true', 'false']).default('false').transform(v => v === 'true'),
  GITHUB_APP_CLIENT_ID: optional, GITHUB_APP_CLIENT_SECRET: optional,
  GITHUB_APP_SLUG: z.string().regex(/^(?:[a-z0-9]+(?:-[a-z0-9]+)*)?$/).max(100).default(''),
  NOTION_CLIENT_ID: optional, NOTION_CLIENT_SECRET: optional,
  NOTION_VERIFIED_CAPABILITIES: optional,
  LINEAR_CLIENT_ID: optional, LINEAR_CLIENT_SECRET: optional,
  SLACK_CLIENT_ID: optional, SLACK_CLIENT_SECRET: optional,
  GOOGLE_CLIENT_ID: optional, GOOGLE_CLIENT_SECRET: optional,
  HUBSPOT_CLIENT_ID: optional, HUBSPOT_CLIENT_SECRET: optional,
  SENTRY_DSN: optional,
  LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
}).superRefine((env, ctx) => {
  const fail = (key: keyof typeof env, message: string) => ctx.addIssue({ code: 'custom', path: [key], message });
  // Field validators already report invalid URLs; do not throw while refining them.
  if (['WEB_ORIGIN', 'API_ORIGIN', 'REDIS_URL', 'DATABASE_URL', 'CLERK_MCP_RESOURCE_URL'].some(key => !URL.canParse(env[key as keyof typeof env] as string))) return;
  if (env.NEXT_PUBLIC_API_ORIGIN !== env.API_ORIGIN) fail('NEXT_PUBLIC_API_ORIGIN', 'Must match API_ORIGIN');
  if (env.CLERK_MCP_RESOURCE_URL !== `${env.API_ORIGIN}/mcp`) fail('CLERK_MCP_RESOURCE_URL', 'Must match canonical MCP resource');
  const loopback = (value: string) => ['localhost', '127.0.0.1', '[::1]'].includes(new URL(value).hostname);
  if (env.APP_MODE === 'local' || env.APP_MODE === 'auth-test') {
    if (env.VAULT_BACKEND !== 'kms' || env.SERVER_VAULT_KEYRING || env.SERVER_VAULT_ACTIVE_KEY_ID) fail('VAULT_BACKEND', 'Server vault unavailable in fixture/auth-only profiles');
  }
  if (env.MCP_OAUTH_ENABLED) {
    if (env.APP_MODE === 'auth-test') fail('MCP_OAUTH_ENABLED', 'OAuth access disabled during dashboard-only authentication testing');
    const clients = env.MCP_OAUTH_CLIENT_IDS.split(',').map(value => value.trim());
    if (!env.CLERK_ISSUER.startsWith('https://') || clients.length > 20 || !clients.length || clients.some(value => {
      if (/^[A-Za-z0-9_-]{1,256}$/.test(value)) return false;
      try { const url = new URL(value); return url.protocol !== 'https:' || Boolean(url.username || url.password || url.search || url.hash) || value.length > 2048; } catch { return true; }
    })) fail('MCP_OAUTH_CLIENT_IDS', 'OAuth requires a canonical issuer and an explicit bounded client allowlist');
  }
  const githubDevelopment = env.APP_MODE === 'live-test' && env.AUTH_HOSTING === 'netlify' && env.DEVELOPMENT_ACCESS === 'github-read-only';
  if (env.DEVELOPMENT_ACCESS !== 'none' && !githubDevelopment) fail('DEVELOPMENT_ACCESS', 'GitHub development access requires the explicit Netlify live-test profile');
  if (!githubDevelopment && env.DEVELOPMENT_OWNER_SUBJECTS) fail('DEVELOPMENT_OWNER_SUBJECTS', 'Owner restriction belongs to GitHub development profile');
  if (env.AUTH_HOSTING !== 'loopback' && env.APP_MODE !== 'auth-test' && !githubDevelopment) fail('AUTH_HOSTING', 'Hosted authentication is development-auth only');
  if (env.AUTH_DATABASE_PROVIDER === 'supabase' && env.APP_MODE !== 'auth-test' && !githubDevelopment) fail('AUTH_DATABASE_PROVIDER', 'Supabase public-endpoint exception is development-auth only');
  if (env.APP_MODE === 'local') {
    if (env.API_BIND_HOST !== '127.0.0.1') fail('API_BIND_HOST', 'Local mode must bind loopback');
    for (const key of ['WEB_ORIGIN', 'API_ORIGIN', 'DATABASE_URL', 'REDIS_URL'] as const) {
      if (!loopback(env[key])) fail(key, 'Local mode requires loopback');
    }
    if (!/^[a-f0-9]{64}$/.test(env.LOCAL_SESSION_SECRET)) fail('LOCAL_SESSION_SECRET', 'Requires generated 32-byte hex key');
    if (!/^[a-f0-9]{64}$/.test(env.LOCAL_VAULT_MASTER_KEY)) fail('LOCAL_VAULT_MASTER_KEY', 'Requires generated 32-byte hex key');
    if (env.CLERK_SECRET_KEY || env.RAZORPAY_KEY_SECRET || env.AWS_KMS_KEY_ID) fail('APP_MODE', 'Cloud auth/vault/billing secrets forbidden in local mode');
    for (const key of ['GITHUB_APP_CLIENT_SECRET', 'NOTION_CLIENT_SECRET', 'LINEAR_CLIENT_SECRET', 'SLACK_CLIENT_SECRET', 'GOOGLE_CLIENT_SECRET', 'HUBSPOT_CLIENT_SECRET', 'SENTRY_DSN'] as const) {
      if (env[key]) fail(key, 'External credentials/telemetry forbidden in local fixture profile');
    }
  } else if (env.APP_MODE === 'auth-test' || githubDevelopment) {
    // Reviewed development profiles share strict Clerk, database and cache boundaries.
    // Provider credentials/vault are allowed only in explicit GitHub read-only mode.
    if (env.API_BIND_HOST !== '127.0.0.1') fail('API_BIND_HOST', 'Authentication test must not open a public listener');
    if (env.AUTH_HOSTING === 'loopback') {
      for (const key of ['WEB_ORIGIN', 'API_ORIGIN', 'REDIS_URL'] as const) {
        if (!loopback(env[key])) fail(key, 'Local authentication test requires loopback');
      }
      const cache = new URL(env.REDIS_URL);
      if (cache.protocol !== 'redis:' || cache.port !== '16379' || cache.pathname !== '/1' || cache.search || cache.hash) fail('REDIS_URL', 'Requires isolated Compose authentication cache');
    } else {
      if (env.AUTH_DATABASE_PROVIDER !== 'supabase') fail('AUTH_DATABASE_PROVIDER', 'Hosted authentication requires the reviewed managed development database');
      for (const key of ['WEB_ORIGIN', 'API_ORIGIN'] as const) {
        const url = new URL(env[key]);
        if (url.protocol !== 'https:' || url.port || !/^[a-z0-9]+(?:-[a-z0-9]+)*\.netlify\.app$/.test(url.hostname)) fail(key, 'Requires exact Netlify development HTTPS origin');
      }
      const cache = new URL(env.REDIS_URL);
      if (cache.protocol !== 'rediss:' || !/^[a-z0-9-]+\.upstash\.io$/.test(cache.hostname) || cache.port !== '6379' || cache.username !== 'default' || !cache.password || cache.pathname !== '/0' || cache.search || cache.hash) fail('REDIS_URL', 'Requires dedicated authenticated Upstash development cache with verified TLS and no connection overrides');
    }
    const database = new URL(env.DATABASE_URL);
    if (env.AUTH_DATABASE_PROVIDER === 'local') {
      if (!loopback(env.DATABASE_URL) || database.pathname !== '/connecthub_clerk_dev' || database.protocol !== 'postgresql:' || database.port !== '15432' || database.search || database.hash) fail('DATABASE_URL', 'Requires isolated Compose database without connection overrides');
      if (env.DATABASE_SCHEMA !== 'public') fail('DATABASE_SCHEMA', 'Compose auth profile uses its dedicated public schema');
    } else {
      const ref = env.SUPABASE_PROJECT_REF;
      const direct = database.hostname === `db.${ref}.supabase.co`;
      const pooled = /^aws-\d+-ap-south-1\.pooler\.supabase\.com$/.test(database.hostname);
      if (!/^[a-z]{20}$/.test(ref)) fail('SUPABASE_PROJECT_REF', 'Requires dedicated project reference');
      if (env.DATABASE_SCHEMA !== 'connecthub') fail('DATABASE_SCHEMA', 'Requires private application schema');
      if (database.protocol !== 'postgresql:' || database.port !== '5432' || database.pathname !== '/postgres' || !(direct || pooled) || database.username !== (direct ? 'connecthub_app' : `connecthub_app.${ref}`) || !database.password || database.hash || database.searchParams.get('sslmode') !== 'verify-full' || [...database.searchParams.keys()].some(key => !['sslmode', 'sslrootcert'].includes(key)) || [...database.searchParams.keys()].some(key => database.searchParams.getAll(key).length !== 1)) fail('DATABASE_URL', 'Requires restricted role, dedicated Supabase project, verified TLS and session/direct port');
    }
    if (!env.CLERK_SECRET_KEY.startsWith('sk_test_')) fail('CLERK_SECRET_KEY', 'Requires development key');
    if (!env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY.startsWith('pk_test_')) fail('NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY', 'Requires development key');
    if (!/^https:\/\/[a-z0-9-]+\.clerk\.accounts\.dev$/.test(env.CLERK_ISSUER)) fail('CLERK_ISSUER', 'Requires exact development issuer');
    if (env.BILLING_ENABLED) fail('BILLING_ENABLED', 'Billing forbidden during authentication testing');
    // Lambda supplies AWS_REGION as platform metadata; it must not enable KMS.
    if (env.AWS_REGION && env.AUTH_HOSTING !== 'netlify') fail('AWS_REGION', 'Unavailable in loopback authentication testing');
    for (const key of ['LOCAL_SESSION_SECRET', 'LOCAL_VAULT_MASTER_KEY', 'AWS_KMS_KEY_ID', 'RAZORPAY_KEY_ID', 'RAZORPAY_KEY_SECRET', 'RAZORPAY_WEBHOOK_SECRET', 'RAZORPAY_PRO_PLAN_ID', 'NEXT_PUBLIC_RAZORPAY_KEY_ID', 'GITHUB_APP_CLIENT_ID', 'GITHUB_APP_CLIENT_SECRET', 'NOTION_CLIENT_ID', 'NOTION_CLIENT_SECRET', 'LINEAR_CLIENT_ID', 'LINEAR_CLIENT_SECRET', 'SLACK_CLIENT_ID', 'SLACK_CLIENT_SECRET', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'HUBSPOT_CLIENT_ID', 'HUBSPOT_CLIENT_SECRET', 'SENTRY_DSN'] as const) {
      if (githubDevelopment && ['GITHUB_APP_CLIENT_ID', 'GITHUB_APP_CLIENT_SECRET'].includes(key)) continue;
      if (env[key]) fail(key, 'Unavailable in this development profile');
    }
    if (githubDevelopment) {
      if (env.VAULT_BACKEND !== 'server') fail('VAULT_BACKEND', 'Development uses the approved server vault');
      try { serverVaultKeys(env.SERVER_VAULT_KEYRING, env.SERVER_VAULT_ACTIVE_KEY_ID); }
      catch { fail('SERVER_VAULT_KEYRING', 'Valid backed-up server keyring required'); }
      if (!/^(user_[A-Za-z0-9]+)(,user_[A-Za-z0-9]+){0,3}$/.test(env.DEVELOPMENT_OWNER_SUBJECTS) || new Set(env.DEVELOPMENT_OWNER_SUBJECTS.split(',')).size !== env.DEVELOPMENT_OWNER_SUBJECTS.split(',').length) fail('DEVELOPMENT_OWNER_SUBJECTS', 'Exact development owner subject required');
      if (!/^[A-Za-z0-9_.-]{1,100}$/.test(env.GITHUB_APP_CLIENT_ID) || !env.GITHUB_APP_CLIENT_SECRET) fail('GITHUB_APP_CLIENT_ID', 'Complete GitHub App configuration required');
    }
  } else {
    if (env.LOCAL_SESSION_SECRET || env.LOCAL_VAULT_MASTER_KEY || env.LOCAL_VAULT_KEY_ID !== 'local-v1') fail('APP_MODE', 'Local secrets forbidden outside local profile');
    for (const key of ['CLERK_SECRET_KEY', 'CLERK_ISSUER', 'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY'] as const) {
      if (!env[key]) fail(key, 'Required outside local profile');
    }
    if (env.VAULT_BACKEND === 'kms') {
      if (!env.AWS_REGION) fail('AWS_REGION', 'KMS requires region');
      if (!env.AWS_KMS_KEY_ID) fail('AWS_KMS_KEY_ID', 'KMS requires exact key ARN');
      if (env.SERVER_VAULT_KEYRING || env.SERVER_VAULT_ACTIVE_KEY_ID) fail('VAULT_BACKEND', 'No automatic vault backend fallback');
    } else {
      try { serverVaultKeys(env.SERVER_VAULT_KEYRING, env.SERVER_VAULT_ACTIVE_KEY_ID); }
      catch { fail('SERVER_VAULT_KEYRING', 'Valid keyring and active key required'); fail('SERVER_VAULT_ACTIVE_KEY_ID', 'Active key must exist'); }
      if (env.AWS_KMS_KEY_ID) fail('AWS_KMS_KEY_ID', 'Ambiguous vault backend configuration');
    }
    for (const key of ['WEB_ORIGIN', 'API_ORIGIN'] as const) {
      if (new URL(env[key]).protocol !== 'https:' || loopback(env[key])) fail(key, 'Nonlocal profile requires public HTTPS');
    }
    if (env.CLERK_ISSUER && (!URL.canParse(env.CLERK_ISSUER) || new URL(env.CLERK_ISSUER).protocol !== 'https:')) fail('CLERK_ISSUER', 'Requires HTTPS');
    if (new URL(env.DATABASE_URL).searchParams.get('sslmode') !== 'verify-full') fail('DATABASE_URL', 'Requires sslmode=verify-full');
    if (new URL(env.REDIS_URL).protocol !== 'rediss:') fail('REDIS_URL', 'Requires Redis TLS');
    if (env.BILLING_ENABLED) {
      for (const key of ['RAZORPAY_KEY_ID', 'RAZORPAY_KEY_SECRET', 'RAZORPAY_WEBHOOK_SECRET', 'RAZORPAY_PRO_PLAN_ID'] as const) {
        if (!env[key]) fail(key, 'Required with billing enabled');
      }
    }
  }
  if (env.APP_MODE !== 'production' && env.RAZORPAY_MODE !== 'test') fail('RAZORPAY_MODE', 'Live payment mode forbidden in development');
  if (env.NEXT_PUBLIC_RAZORPAY_KEY_ID && env.NEXT_PUBLIC_RAZORPAY_KEY_ID !== env.RAZORPAY_KEY_ID) fail('NEXT_PUBLIC_RAZORPAY_KEY_ID', 'Must match server public key ID');
});

export type Config = z.infer<typeof envSchema>;
export class ConfigurationError extends Error {
  readonly variables: string[];
  constructor(variables: string[]) {
    super(`Invalid or missing configuration: ${variables.join(', ')}`);
    this.variables = variables;
  }
}
export function parseConfig(env: Record<string, string | undefined>): Config {
  const unexpectedPublic = Object.keys(env).filter(key => key.startsWith('NEXT_PUBLIC_') && !['NEXT_PUBLIC_API_ORIGIN', 'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY', 'NEXT_PUBLIC_RAZORPAY_KEY_ID'].includes(key));
  if (unexpectedPublic.length) throw new ConfigurationError(unexpectedPublic);
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) throw new ConfigurationError([...new Set(parsed.error.issues.map(issue => String(issue.path[0] ?? 'APP_MODE')))].sort());
  return parsed.data;
}
export function publicConfig(config: Config) {
  return {
    NEXT_PUBLIC_API_ORIGIN: config.NEXT_PUBLIC_API_ORIGIN,
    NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: config.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY,
    NEXT_PUBLIC_RAZORPAY_KEY_ID: config.NEXT_PUBLIC_RAZORPAY_KEY_ID,
  };
}
