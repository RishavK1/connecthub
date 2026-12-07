import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
export function webEnvironment(parent = process.env) {
  if (parent.VERCEL && parent.APP_MODE !== 'live-test') throw new Error('Vercel requires explicitly configured private live-test mode; no local/demo or production fallback.');
  if (parent.NETLIFY && (parent.APP_MODE !== 'auth-test' || parent.AUTH_HOSTING !== 'netlify')) throw new Error('Netlify requires the explicit hosted authentication development profile.');
  const home = resolve('.local/web-home');
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const env = {
    PATH: parent.PATH || '',
    HOME: home,
    TMPDIR: parent.TMPDIR || '',
    APP_MODE: parent.APP_MODE || 'local',
    AUTH_HOSTING: parent.AUTH_HOSTING || 'loopback',
    APP_NAME: parent.APP_NAME || 'ConnectHub',
    WEB_ORIGIN: parent.WEB_ORIGIN || 'http://localhost:3000',
    NEXT_PUBLIC_API_ORIGIN: parent.NEXT_PUBLIC_API_ORIGIN || 'http://localhost:4000',
    NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: parent.APP_MODE === 'local' ? '' : parent.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY || '',
    NEXT_TELEMETRY_DISABLED: '1',
    NEXT_DISABLE_SWC_WASM: '1',
    NODE_OPTIONS: `--require=${JSON.stringify(resolve('scripts/no-next-downloads.cjs'))}`,
  };
  if (parent.NODE_ENV) env.NODE_ENV = parent.NODE_ENV;
  // Server middleware only; provider/database/vault/billing secrets stay out.
  if (parent.APP_MODE && parent.APP_MODE !== 'local') env.CLERK_SECRET_KEY = parent.CLERK_SECRET_KEY || '';
  return env;
}
