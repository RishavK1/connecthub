import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createPool, transaction } from '../packages/database/src/index.ts';
import { parseConfig } from '../packages/config/src/index.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' && process.env.APPROVE_MIGRATION !== 'yes') {
  console.error('Nonlocal migration requires separately reviewed APPROVE_MIGRATION=yes.');
  process.exit(1);
}
const db = createPool(config.DATABASE_URL);
try {
  await transaction(db, async client => {
    await client.query("SELECT pg_advisory_xact_lock(hashtext('connecthub:migrations'))");
    await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      name text PRIMARY KEY, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`);
    for (const name of readdirSync('packages/database/prisma/migrations').sort()) {
      const sql = readFileSync(`packages/database/prisma/migrations/${name}/migration.sql`, 'utf8');
      const digest = createHash('sha256').update(sql).digest('hex');
      const previous = await client.query('SELECT digest FROM schema_migrations WHERE name=$1', [name]);
      if (previous.rows[0]) {
        if (previous.rows[0].digest !== digest) throw new Error('Applied migration modified: ' + name);
        console.log('Already applied:', name);
      } else {
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations(name,digest) VALUES($1,$2)', [name, digest]);
        console.log('Applied:', name);
      }
    }
  });
} catch {
  console.error('Migration failed. Transaction rolled back; inspect database/schema compatibility without exposing connection credentials.');
  process.exitCode = 1;
} finally { await db.end(); }
