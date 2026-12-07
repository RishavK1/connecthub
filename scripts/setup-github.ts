import { lstat, readFile } from 'node:fs/promises';
import { parseEnv } from 'node:util';
import { startGithubRegistration } from './github-registration.ts';

try {
  const output = '.env.github';
  const exists = await lstat(output).then(() => true, error => { if (error.code === 'ENOENT') return false; throw error; });
  if (exists) throw new Error('Existing setup preserved');
  const profile = parseEnv(await readFile('.env.netlify-api', 'utf8'));
  const setup = await startGithubRegistration({ webOrigin: profile.WEB_ORIGIN!, apiOrigin: profile.API_ORIGIN!, output });
  console.log(`Open this local setup page: ${setup.url}`);
  console.log('Review App creation on GitHub yourself. Setup expires after ten minutes. Credentials stay in ignored .env.github; running services are unchanged.');
  const stop = () => setup.close();
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  const result = await setup.done;
  setup.close();
  process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop);
  console.log(`GitHub setup ${result}. No values displayed; no product connection or deployment performed.`);
  if (result !== 'saved') process.exitCode = 1;
} catch {
  console.error('GitHub setup unavailable. Requires .env.netlify-api with canonical HTTPS origins and no existing .env.github. Existing files are preserved.');
  process.exitCode = 1;
}
