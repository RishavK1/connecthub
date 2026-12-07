import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseEnv } from 'node:util';
import { parseConfig } from '../packages/config/src/index.ts';
import { createPool } from '../packages/database/src/index.ts';
import { migrationFiles } from '../packages/database/src/migrations.ts';
import { assertRuntimeDatabaseRole } from '../packages/database/src/roles.ts';

const config=parseConfig(process.env);
if(config.APP_MODE!=='auth-test'||config.AUTH_DATABASE_PROVIDER!=='supabase'||config.DATABASE_SCHEMA!=='connecthub') throw new Error('Explicit managed development profile required');
const cloudUrl=new URL(config.DATABASE_URL);
const localEnv=parseEnv(readFileSync('.env','utf8'));
const localConfig=parseConfig(localEnv);
const localUrl=new URL(localConfig.DATABASE_URL);
if(localConfig.APP_MODE!=='local'||localUrl.hostname!=='localhost'||localUrl.port!=='15432'||localUrl.pathname!=='/connect'||localUrl.username!=='connect') throw new Error('Disposable local Compose restore target required');
const image=readFileSync('infra/docker/compose.yaml','utf8').match(/image: (postgres:[^\s]+)/)?.[1];
if(!image||!/^postgres:17\.[^@]+@sha256:[a-f0-9]{64}$/.test(image)) throw new Error('Pinned installed PostgreSQL17 image required');
const ca=cloudUrl.searchParams.get('sslrootcert');
if(ca!=='infra/aws/supabase-root-2021.crt') throw new Error('Reviewed official CA required');
const name=`ch_managed_restore_${randomUUID().replaceAll('-','')}`;
const cloud=createPool(config.DATABASE_URL);
const admin=createPool(localConfig.DATABASE_URL);
const restoreUrl=new URL(localUrl); restoreUrl.pathname=`/${name}`;
let client,restored,dump,created=false,inSnapshot=false;
const started=Date.now();
const baseEnv={PATH:process.env.PATH||'',HOME:process.env.HOME||'',TMPDIR:process.env.TMPDIR||''};
function docker(args,env=baseEnv,input) {
  const result=spawnSync('docker',args,{env,input,maxBuffer:64*1024*1024,timeout:60000});
  if(result.error||result.status!==0) throw new Error('Database backup/restore subprocess failed; output suppressed');
  return result.stdout;
}
function quoted(name) {
  if(!/^[a-z][a-z0-9_]*$/.test(name)) throw new Error('Unexpected application table identifier');
  return `"${name}"`;
}
async function inventory(db) {
  const tables=(await db.query("SELECT tablename FROM pg_tables WHERE schemaname='connecthub' ORDER BY tablename")).rows.map(row=>row.tablename);
  if(!tables.length||tables.length>100) throw new Error('Unexpected application table inventory');
  const counts=[];
  for(const table of tables) counts.push({table,rows:(await db.query(`SELECT count(*)::text AS n FROM connecthub.${quoted(table)}`)).rows[0].n});
  const constraints=(await db.query(`SELECT c.relname AS table_name,k.conname,pg_get_constraintdef(k.oid) AS definition
    FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='connecthub' AND k.contype='f' ORDER BY c.relname,k.conname`)).rows;
  const migrations=(await db.query('SELECT name,digest FROM connecthub.schema_migrations ORDER BY name')).rows;
  return {counts,constraints,migrations};
}
try {
  await assertRuntimeDatabaseRole(cloud);
  client=await cloud.connect();
  await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY'); inSnapshot=true;
  // Exported snapshot keeps inventory and pg_dump on the exact same data version.
  const snapshot=(await client.query('SELECT pg_export_snapshot() AS id')).rows[0].id;
  if(!/^[0-9A-F-]+$/i.test(snapshot)) throw new Error('Unexpected snapshot identifier');
  const expected=await inventory(client);
  dump=docker(['run','--rm','--pull=never','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges',
    '--mount',`type=bind,source=${resolve(ca)},target=/ca.crt,readonly`,
    '-e','PGPASSWORD','-e','PGSSLMODE','-e','PGSSLROOTCERT',image,
    'pg_dump','--host',cloudUrl.hostname,'--port','5432','--username',decodeURIComponent(cloudUrl.username),'--dbname','postgres',
    '--schema=connecthub','--format=custom','--no-owner','--no-privileges',`--snapshot=${snapshot}`],
    {...baseEnv,PGPASSWORD:decodeURIComponent(cloudUrl.password),PGSSLMODE:'verify-full',PGSSLROOTCERT:'/ca.crt'});
  if(!dump.length) throw new Error('Empty dump refused');
  await client.query('ROLLBACK'); inSnapshot=false; client.release(); client=undefined;
  await admin.query(`CREATE DATABASE "${name}"`); created=true;
  restored=createPool(restoreUrl.toString());
  await restored.query('CREATE SCHEMA extensions; CREATE EXTENSION pg_trgm WITH SCHEMA extensions');
  docker(['compose','-f','infra/docker/compose.yaml','exec','-T','postgres','pg_restore','-U','connect','-d',name,
    '--no-owner','--no-privileges','--exit-on-error'],{...baseEnv,PGOPTIONS:'-c search_path=connecthub,extensions'},dump);
  // Set search path for constraint deparsing to match the source role defaults.
  await restored.query(`ALTER DATABASE "${name}" SET search_path=connecthub,extensions`);
  await restored.end(); restored=createPool(restoreUrl.toString());
  const actual=await inventory(restored);
  if(JSON.stringify(actual)!==JSON.stringify(expected)) throw new Error('Restored inventory differs from consistent snapshot');
  if(actual.migrations.length!==migrationFiles().length||actual.constraints.length<20) throw new Error('Incomplete restored schema');
  mkdirSync('test-results',{recursive:true});
  writeFileSync('test-results/recovery-managed.json',JSON.stringify({checkedAt:new Date().toISOString(),profile:'supabase-development',passed:true,
    tables:actual.counts.length,foreignKeys:actual.constraints.length,migrations:actual.migrations.length,dumpBytes:dump.length,
    rowsMatched:true,durationMs:Date.now()-started,sourceWrites:false,dumpStoredOnDisk:false,
    limitations:'Logical application-schema restore to disposable local PostgreSQL only; no Supabase PITR/platform backup, full-role restoration, cloud failover, KMS credential recovery or RTO/RPO claim.'},null,2)+'\n',{mode:0o600});
  console.log('Managed application-schema recovery PASS: consistent snapshot, all row counts, migration digests and foreign-key definitions match. Source read-only; dump held in memory.');
} catch {
  console.error('Managed recovery rehearsal failed; database contents, credentials and subprocess output suppressed. No source mutation or destructive cloud command was issued.');
  process.exitCode=1;
} finally {
  dump?.fill(0);
  if(client) { if(inSnapshot) await client.query('ROLLBACK').catch(()=>{}); client.release(); }
  await restored?.end();
  if(created) {
    try { await admin.query(`DROP DATABASE "${name}"`); }
    catch { console.error('Disposable local restore cleanup failed; inspect ch_managed_restore_ databases. No source database dropped.'); process.exitCode=1; }
  }
  await Promise.all([cloud.end(),admin.end()]);
}
