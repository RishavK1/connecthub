import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { loadRootEnv } from './root-env.mjs';
import { parseConfig } from '../packages/config/src/index.ts';
import { createPool } from '../packages/database/src/index.ts';
import { credentialVault, localKeyWrapper } from '../apps/api/src/modules/vault/vault.ts';
import { implementedTools } from '../packages/integrations/src/registry.ts';

loadRootEnv();
const config = parseConfig(process.env);
const source = new URL(config.DATABASE_URL);
if (config.APP_MODE !== 'local' || !['localhost', '127.0.0.1'].includes(source.hostname) ||
    source.port !== '15432' || source.pathname !== '/connect' || source.username !== 'connect') {
  throw new Error('Backup rehearsal requires the project local Compose database. No other database is accepted.');
}
const databaseName = `ch_restore_${randomUUID().replaceAll('-', '')}`;
const admin = createPool(config.DATABASE_URL);
const restoredUrl = new URL(config.DATABASE_URL);
restoredUrl.pathname = `/${databaseName}`;
let restored;
let created = false;
const started = Date.now();
const compose = ['compose', '-f', 'infra/docker/compose.yaml', 'exec', '-T', 'postgres'];
function docker(args, input) {
  const result = spawnSync('docker', [...compose, ...args], {
    input, maxBuffer: 64 * 1024 * 1024, timeout: 60_000,
    env: { PATH: process.env.PATH || '', HOME: process.env.HOME || '', TMPDIR: process.env.TMPDIR || '' },
  });
  if (result.status !== 0 || result.error) throw new Error('Local backup/restore command failed; command output suppressed.');
  return result.stdout;
}
try {
  // pg_dump takes a consistent snapshot; no source writes, schema changes or
  // destructive restore options are issued. The dump remains only in memory.
  const dump = docker(['pg_dump', '-U', 'connect', '-d', 'connect', '--format=custom', '--no-owner', '--no-privileges']);
  if (!dump.length) throw new Error('Empty dump refused.');
  await admin.query(`CREATE DATABASE "${databaseName}"`);
  created = true;
  docker(['pg_restore', '-U', 'connect', '-d', databaseName, '--no-owner', '--no-privileges', '--exit-on-error'], dump);
  restored = createPool(restoredUrl.toString());
  const migrations = (await restored.query('SELECT name,digest FROM schema_migrations ORDER BY name')).rows;
  const expected = (await admin.query('SELECT name,digest FROM schema_migrations ORDER BY name')).rows;
  if (JSON.stringify(migrations) !== JSON.stringify(expected)) throw new Error('Restored migration ledger mismatch.');
  const tools = (await restored.query('SELECT count(*)::int n FROM tools')).rows[0].n;
  if (tools !== implementedTools.length) throw new Error('Restored catalog mismatch; seed the current registry before rehearsing recovery.');
  const constraints = (await restored.query("SELECT count(*)::int n FROM pg_constraint WHERE contype='f' AND connamespace='public'::regnamespace")).rows[0].n;
  if (constraints < 20) throw new Error('Restored foreign key constraints missing.');
  const row = (await restored.query("SELECT * FROM credentials WHERE key_id='local-v1' ORDER BY created_at LIMIT 1")).rows[0];
  if (!row) throw new Error('No local encrypted credential available to verify restore decryption.');
  const vault = credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local'));
  await vault.decrypt(row, {
    credentialId: row.id, workspaceId: row.workspace_id, projectId: row.project_id,
    provider: row.provider, schemaVersion: row.schema_version,
  });
  mkdirSync('test-results', { recursive: true });
  writeFileSync('test-results/backup-restore-local.json', JSON.stringify({
    profile: 'local', passed: true, dumpBytes: dump.length, tools, foreignKeys: constraints,
    migrations: migrations.length, credentialDecryption: 'passed', durationMs: Date.now() - started,
    limitations: 'Local logical restore only; not RDS/PITR, external KMS, disaster recovery or recovery-time objective verification.',
  }, null, 2) + '\n', { mode: 0o600 });
  console.log('Local pg_dump/pg_restore rehearsal passed: migration ledger, catalog, foreign keys and encrypted credential decryption verified. Source database unchanged.');
} catch {
  console.error('Backup rehearsal failed. Details and dump suppressed to avoid exposing data.');
  process.exitCode = 1;
} finally {
  await restored?.end();
  // Only this invocation's successfully created, random-named disposable DB.
  if (created) {
    try { await admin.query(`DROP DATABASE "${databaseName}"`); }
    catch { console.error('Disposable restore database cleanup failed; inspect local ch_restore_ databases. No source database was dropped.'); process.exitCode = 1; }
  }
  await admin.end();
}
