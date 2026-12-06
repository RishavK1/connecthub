import { spawnSync } from 'node:child_process';
import { loadRootEnv } from './root-env.mjs';
loadRootEnv();
const result = spawnSync(process.execPath, ['node_modules/typescript/bin/tsc', '--noEmit', 'false', '--rewriteRelativeImportExtensions', '--outDir', 'dist'], { stdio: 'inherit' });
if (result.status !== 0) process.exit(result.status ?? 1);
const web = spawnSync(process.execPath, ['scripts/build-web.mjs'], { stdio: 'inherit' });
if (web.status !== 0) process.exit(web.status ?? 1);
console.log('API/shared TypeScript and Next web build complete. This does not satisfy production launch gates.');
