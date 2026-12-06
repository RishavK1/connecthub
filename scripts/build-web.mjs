import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { loadRootEnv } from './root-env.mjs';
import { webEnvironment } from './web-env.mjs';
import { checkNetlify } from './check-netlify.ts';
const profile = process.env.AUTH_DATABASE_PROVIDER === 'supabase' ? '.env.supabase' : process.env.APP_MODE === 'auth-test' ? '.env.clerk' : '.env';
if (!process.env.NETLIFY && existsSync(profile)) loadRootEnv(profile);
if (process.env.NETLIFY) checkNetlify(process.env, 'web');
if (!['local', 'auth-test', 'live-test'].includes(process.env.APP_MODE || '')) throw new Error('Web build requires explicit local, auth-test or private live-test mode. Production launch remains gated.');
if (process.env.APP_MODE === 'auth-test' && !process.env.NETLIFY) {
  const { parseConfig } = await import('../packages/config/src/index.ts');
  parseConfig(process.env);
}
if (process.env.APP_MODE === 'live-test' || process.env.NETLIFY) {
  if (process.env.NETLIFY && (process.env.APP_MODE !== 'auth-test' || process.env.AUTH_HOSTING !== 'netlify')) throw new Error('Hosted web requires explicit auth-only development configuration.');
  for (const key of ['WEB_ORIGIN', 'NEXT_PUBLIC_API_ORIGIN']) {
    const url = new URL(process.env[key] || '');
    if (url.protocol !== 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error('Private web build requires exact HTTPS origins.');
  }
  if (!process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY || !process.env.CLERK_SECRET_KEY) throw new Error('Private web build requires Clerk configuration; keyless/demo fallback is disabled.');
}
const result = spawnSync(process.execPath, ['node_modules/next/dist/bin/next', 'build', '--webpack'], {
  cwd: 'apps/web', stdio: 'inherit', env: { ...webEnvironment(), NODE_ENV: 'production' },
});
process.exitCode = result.status ?? 1;
