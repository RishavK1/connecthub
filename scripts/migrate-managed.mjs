import { createPool } from '../packages/database/src/index.ts';
import { migrateDatabase, migrationPlan } from '../packages/database/src/migrations.ts';
const url = new URL(process.env.DATABASE_MIGRATION_URL || 'https://invalid');
const ref = process.env.SUPABASE_PROJECT_REF;
if (!/^[a-z]{20}$/.test(ref || '') || !/^aws-\d+-ap-south-1\.pooler\.supabase\.com$/.test(url.hostname) || url.protocol!=='postgresql:' || url.port!=='5432' || url.pathname!=='/postgres' || url.username!==`connecthub_migrator.${ref}` || url.searchParams.get('sslmode')!=='verify-full' || [...url.searchParams.keys()].some(key=>!['sslmode','sslrootcert'].includes(key))) throw new Error('Reviewed managed migration profile with verified TLS required');
const db = createPool(url.toString());
try {
  if (process.argv.includes('--apply')) {
    if (process.env.APPROVE_MIGRATION !== 'yes') throw new Error('Reviewed APPROVE_MIGRATION=yes required');
    console.log('Applied migrations:',await migrateDatabase(db,true));
  }
  const client = await db.connect();
  try {
    await client.query('SET ROLE connecthub_owner');
    // The checked-out client keeps SET ROLE and all history reads together.
    console.log('Migration plan:',await migrationPlan({ query: client.query.bind(client) },'connecthub'));
  } finally { await client.query('RESET ROLE'); client.release(); }
} catch {
  console.error('Managed migration/plan failed. No credentials or connection values displayed.');
  process.exitCode=1;
} finally { await db.end(); }
