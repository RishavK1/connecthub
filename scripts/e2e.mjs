import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { loadRootEnv } from './root-env.mjs';
loadRootEnv();
if (process.env.APP_MODE !== 'local') throw new Error('Browser tests require local profile; no real accounts or payments allowed.');
const chrome = process.env.CHROME_EXECUTABLE || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
if (!existsSync(chrome)) {
  console.error('An already-installed Chrome is required. Set CHROME_EXECUTABLE to its path after review; this command never downloads a browser.');
  process.exit(1);
}
for (const url of ['http://localhost:3000', 'http://localhost:4000/health/ready']) {
  try { if (!(await fetch(url, { signal: AbortSignal.timeout(3000) })).ok) throw new Error(); }
  catch { console.error('Start pnpm dev before pnpm test:e2e. Local services are not ready.'); process.exit(1); }
}
const result = spawnSync(process.execPath, ['node_modules/@playwright/test/cli.js', 'test'], {
  stdio: 'inherit',
  env: { PATH: process.env.PATH || '', HOME: process.env.HOME || '', TMPDIR: process.env.TMPDIR || '', CHROME_EXECUTABLE: chrome, PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: '1', CI: '1' },
});
process.exitCode = result.status ?? 1;
