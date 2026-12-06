import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { transaction, type Database } from './index.ts';

export function migrationFiles() {
  return readdirSync('packages/database/prisma/migrations').sort().map(name => {
    if (!/^\d{12}_[a-z0-9_]+$/.test(name)) throw new Error('Unexpected migration filename');
    const sql = readFileSync(`packages/database/prisma/migrations/${name}/migration.sql`, 'utf8');
    return { name, sql, digest: createHash('sha256').update(sql).digest('hex') };
  });
}
export async function migrationPlan(db: Database, schema: 'public' | 'connecthub' = 'public') {
  const exists = (await db.query(`SELECT to_regclass('${schema}.schema_migrations') IS NOT NULL AS present`)).rows[0]?.present;
  const previous = exists ? (await db.query<{ name: string; digest: string }>(`SELECT name,digest FROM ${schema}.schema_migrations`)).rows : [];
  const files = migrationFiles();
  if (previous.some(row => !files.some(file => file.name === row.name && file.digest === row.digest))) throw new Error('Migration history differs from reviewed source');
  return files.map(({ name, digest }) => ({ name, digest, status: previous.some(row => row.name === name) ? 'applied' as const : 'pending' as const }));
}
export async function migrateDatabase(db: Database, managedRoles = false) {
  const schema = managedRoles ? 'connecthub' : 'public';
  return transaction(db, async client => {
    await client.query("SELECT pg_advisory_xact_lock(hashtext('connecthub:migrations'))");
    if (managedRoles) { await client.query('SET LOCAL ROLE connecthub_owner'); await client.query('SET LOCAL search_path=connecthub,extensions'); }
    await client.query(`CREATE TABLE IF NOT EXISTS ${schema}.schema_migrations (name text PRIMARY KEY, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`);
    const previous = (await client.query<{ name: string; digest: string }>(`SELECT name,digest FROM ${schema}.schema_migrations`)).rows;
    const files = migrationFiles();
    if (previous.some(row => !files.some(file => file.name === row.name && file.digest === row.digest))) throw new Error('Migration history differs from reviewed source');
    const applied: string[] = [];
    for (const file of files) {
      if (previous.some(row => row.name === file.name)) continue;
      await client.query(file.sql);
      await client.query(`INSERT INTO ${schema}.schema_migrations(name,digest) VALUES($1,$2)`, [file.name, file.digest]);
      applied.push(file.name);
    }
    if (managedRoles) await client.query('REVOKE INSERT,UPDATE,DELETE ON connecthub.schema_migrations FROM connecthub_app');
    return applied;
  });
}
