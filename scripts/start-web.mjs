import { spawn } from 'node:child_process';
import { parseConfig } from '../packages/config/src/index.ts';
import { webEnvironment } from './web-env.mjs';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'live-test') throw new Error('This launcher is for private live-test only; local development uses pnpm dev and production remains gated.');
const child = spawn(process.execPath, ['node_modules/next/dist/bin/next', 'start', '--hostname', '127.0.0.1', '--port', '3000'],
  { cwd: 'apps/web', stdio: 'inherit', env: { ...webEnvironment(), NODE_ENV: 'production' } });
for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => child.kill('SIGTERM'));
child.once('exit', code => { process.exitCode = code ?? 1; });
