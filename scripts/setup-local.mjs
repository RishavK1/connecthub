import { existsSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { parseEnv } from 'node:util';
import { spawnSync } from 'node:child_process';

export function prepareLocalEnv(path = '.env', parent = process.env) {
  const existing = existsSync(path) ? readFileSync(path, 'utf8') : '';
  const values = parseEnv(existing);
  if ((parent.APP_MODE && parent.APP_MODE !== 'local') || (values.APP_MODE && values.APP_MODE !== 'local') || parent.NODE_ENV === 'production') {
    throw new Error('setup:local refuses nonlocal/production environments.');
  }
  const template = parseEnv(readFileSync(new URL('../.env.example', import.meta.url), 'utf8'));
  const additions = [];
  for (const [key, defaultValue] of Object.entries(template)) {
    if (!(key in values)) {
      // Only secret material is generated; identifiers such as
      // LOCAL_VAULT_KEY_ID keep their reviewed template default.
      const generated = key === 'LOCAL_SESSION_SECRET' || key === 'LOCAL_VAULT_MASTER_KEY';
      values[key] = generated ? randomBytes(32).toString('hex') : defaultValue;
      additions.push(`${key}=${JSON.stringify(values[key])}`);
    } else if ((key === 'LOCAL_SESSION_SECRET' || key === 'LOCAL_VAULT_MASTER_KEY') && !values[key]) {
      // Existing even-empty values are never overwritten.
      throw new Error(`${key} is present but empty. Remove that empty entry to allow local generation.`);
    }
  }
  const effective = { ...values, ...Object.fromEntries(Object.entries(parent).filter(([key]) => key in template)) };
  // This dependency-free guard runs before any package installation.
  for (const key of ['WEB_ORIGIN', 'API_ORIGIN', 'DATABASE_URL', 'REDIS_URL']) {
    if (!URL.canParse(effective[key]) || !['localhost', '127.0.0.1', '[::1]'].includes(new URL(effective[key]).hostname)) throw new Error(`${key} must be loopback for setup:local.`);
  }
  for (const key of ['LOCAL_SESSION_SECRET', 'LOCAL_VAULT_MASTER_KEY']) if (!/^[a-f0-9]{64}$/.test(effective[key])) throw new Error(`${key} requires a generated 32-byte hex key.`);
  if (additions.length) writeFileSync(path, existing + (existing && !existing.endsWith('\n') ? '\n' : '') + additions.join('\n') + '\n', { mode: 0o600 });
  chmodSync(path, 0o600);
  return values;
}
function run(command, args, env) {
  const result = spawnSync(command, args, { stdio: 'inherit', env });
  if (result.error || result.status !== 0) throw new Error(`Local setup step failed: ${command}. No destructive reset was attempted.`);
}
if (process.argv[1] && import.meta.url === new URL(process.argv[1], 'file:').href) {
  try {
    const env = { ...prepareLocalEnv(), ...process.env };
    if (Number(process.versions.node.split('.')[0]) !== 24) console.warn('Target runtime is Node 24 LTS; current host runtime differs.');
    const reviewed = JSON.parse(readFileSync('scripts/install-policy.json', 'utf8')).lockSha256;
    const actual = createHash('sha256').update(readFileSync('pnpm-lock.yaml')).digest('hex');
    if (actual !== reviewed) throw new Error('Lockfile changed after review. Stop and review new artifacts before installing.');
    if (!existsSync('node_modules/.modules.yaml')) {
      run(process.execPath, ['.local/review/pnpm/package/bin/pnpm.cjs', 'install', '--frozen-lockfile', '--ignore-scripts'], process.env);
    }
    const { parseConfig } = await import('../packages/config/src/index.ts');
    parseConfig(env);
    const docker = spawnSync('docker', ['info', '--format', '{{.ServerVersion}}'], { encoding: 'utf8' });
    if (docker.status !== 0) throw new Error('Docker daemon unavailable. Start installed Docker Desktop, then rerun setup:local. No cloud service needed.');
    run('docker', ['compose', '-f', 'infra/docker/compose.yaml', 'up', '-d', '--wait'], env);
    run(process.execPath, ['scripts/migrate.mjs'], env);
    run(process.execPath, ['packages/database/src/seed.ts'], env);
    console.log('Local setup complete. Existing env values preserved. Run pnpm dev; fixture data is not live.');
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Local setup failed.');
    process.exitCode = 1;
  }
}
