import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { parseConfig } from '../packages/config/src/index.ts';
import { webEnvironment } from './web-env.mjs';
const config = parseConfig(process.env);
if (!['local', 'auth-test'].includes(config.APP_MODE)) throw new Error('dev requires explicit local or auth-test profile.');
const webOrigin = new URL(config.WEB_ORIGIN);
const children = [spawn(process.execPath, ['--watch', 'apps/api/src/main.ts'], { stdio: 'inherit' })];
if (existsSync('apps/web/node_modules/next/dist/bin/next')) {
  // Clerk decorates requests with a same-origin rewrite. Bind the canonical
  // loopback hostname so Next does not treat localhost -> 127.0.0.1 as external.
  children.push(spawn(process.execPath, ['node_modules/next/dist/bin/next', 'dev', '--webpack', '--hostname', webOrigin.hostname.replace(/^\[|\]$/g, ''), '--port', webOrigin.port || '80'], { cwd: 'apps/web', stdio: 'inherit', env: webEnvironment() }));
} else console.warn('Web application not implemented/installed yet. API only; this is not a completed local platform.');
let stopping = false;
function stop(code = 0) {
  if (stopping) return;
  stopping = true;
  for (const child of children) child.kill('SIGTERM');
  process.exitCode = code;
}
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => stop());
for (const child of children) child.once('exit', code => { if (!stopping) stop(code ?? 1); });
