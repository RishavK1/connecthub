import { pathToFileURL } from 'node:url';
import { parseConfig } from '../packages/config/src/index.ts';

export function checkNetlify(environment: Record<string, string | undefined>, target: string | undefined) {
  if (!target || !['api', 'web'].includes(target)) throw new Error('Explicit API or web target required');
  if (environment.AUTH_HOSTING !== 'netlify' || !(environment.APP_MODE === 'auth-test' || (environment.APP_MODE === 'live-test' && environment.DEVELOPMENT_ACCESS === 'github-read-only'))) throw new Error('Netlify requires a reviewed authentication or GitHub read-only development profile');
  if (target === 'api') return parseConfig(environment);
  // Web builds must not receive API database, cache, vault or provider secrets.
  for (const key of ['DATABASE_URL', 'REDIS_URL', 'SERVER_VAULT_KEYRING', 'LOCAL_SESSION_SECRET', 'LOCAL_VAULT_MASTER_KEY', 'AWS_KMS_KEY_ID', 'RAZORPAY_KEY_SECRET', 'GITHUB_APP_CLIENT_SECRET', 'NOTION_CLIENT_SECRET', 'LINEAR_CLIENT_SECRET', 'SLACK_CLIENT_SECRET', 'GOOGLE_CLIENT_SECRET', 'HUBSPOT_CLIENT_SECRET']) {
    if (environment[key]) throw new Error(`Server-only variable forbidden in web project: ${key}`);
  }
  for (const key of ['WEB_ORIGIN', 'NEXT_PUBLIC_API_ORIGIN']) {
    const url = new URL(environment[key] || '');
    if (url.protocol !== 'https:' || url.port || url.username || url.password || url.pathname !== '/' || url.search || url.hash || !/^[a-z0-9]+(?:-[a-z0-9]+)*\.netlify\.app$/.test(url.hostname)) throw new Error(`Exact Netlify HTTPS origin required: ${key}`);
  }
  if (!environment.CLERK_SECRET_KEY?.startsWith('sk_test_') || !environment.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY?.startsWith('pk_test_')) throw new Error('Clerk development configuration required');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { checkNetlify(process.env, process.argv[2]); console.log('Netlify development configuration: PASS (not live verification).'); }
  catch { console.error('Netlify configuration invalid. Check the target profile and required variable names; values suppressed.'); process.exitCode = 1; }
}
