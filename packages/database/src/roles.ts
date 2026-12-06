import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import { transaction, type Database } from './index.ts';

export function scramVerifier(password: string) {
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(password)) throw new Error('Requires a generated database password');
  const salt = randomBytes(16);
  const salted = pbkdf2Sync(password, salt, 4096, 32, 'sha256');
  try {
    const client = createHmac('sha256', salted).update('Client Key').digest();
    const stored = createHash('sha256').update(client).digest('base64');
    client.fill(0);
    const server = createHmac('sha256', salted).update('Server Key').digest('base64');
    return `SCRAM-SHA-256$4096:${salt.toString('base64')}$${stored}:${server}`;
  } finally { salted.fill(0); }
}

// Only password verifiers cross the bootstrap boundary; plaintext stays local.
// This targets a dedicated project, never Supabase's public/auth/storage schemas.
export function databaseBootstrapSql(input: { runtimeVerifier: string; migrationVerifier: string }) {
  const valid = /^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
  if (!valid.test(input.runtimeVerifier) || !valid.test(input.migrationVerifier) || input.runtimeVerifier === input.migrationVerifier) throw new Error('Distinct SCRAM verifiers required');
  return `DO $bootstrap$
BEGIN
  IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='connecthub' AND c.relkind IN ('r','p','v','m','S','f') AND pg_get_userbyid(c.relowner)<>'connecthub_owner') THEN
    RAISE EXCEPTION 'Existing application objects require ownership review';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='connecthub_owner') THEN CREATE ROLE connecthub_owner NOLOGIN NOINHERIT; END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='connecthub_migrator') THEN
    CREATE ROLE connecthub_migrator LOGIN NOINHERIT PASSWORD '${input.migrationVerifier}';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='connecthub_app') THEN
    CREATE ROLE connecthub_app LOGIN NOINHERIT PASSWORD '${input.runtimeVerifier}';
  END IF;
  IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('connecthub_owner','connecthub_migrator','connecthub_app')
    AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR (rolname='connecthub_owner' AND rolcanlogin))) THEN
    RAISE EXCEPTION 'Unsafe existing application roles';
  END IF;
  EXECUTE format('GRANT connecthub_owner TO %I',current_user);
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO connecthub_migrator,connecthub_app',current_database());
  EXECUTE format('ALTER ROLE connecthub_migrator IN DATABASE %I SET search_path=connecthub,extensions',current_database());
  EXECUTE format('ALTER ROLE connecthub_app IN DATABASE %I SET search_path=connecthub,extensions',current_database());
END $bootstrap$;
GRANT connecthub_owner TO connecthub_migrator;
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA extensions;
CREATE SCHEMA IF NOT EXISTS connecthub AUTHORIZATION connecthub_owner;
REVOKE ALL ON SCHEMA connecthub FROM PUBLIC;
GRANT USAGE ON SCHEMA connecthub,extensions TO connecthub_owner,connecthub_migrator,connecthub_app;
ALTER DEFAULT PRIVILEGES FOR ROLE connecthub_owner IN SCHEMA connecthub GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO connecthub_app;
ALTER DEFAULT PRIVILEGES FOR ROLE connecthub_owner IN SCHEMA connecthub GRANT USAGE,SELECT ON SEQUENCES TO connecthub_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA connecthub TO connecthub_app;
GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA connecthub TO connecthub_app;
DO $history$ BEGIN IF to_regclass('connecthub.schema_migrations') IS NOT NULL THEN
  REVOKE INSERT,UPDATE,DELETE ON connecthub.schema_migrations FROM connecthub_app;
END IF; END $history$;`;
}
export async function prepareDatabaseRoles(db: Database, input: { runtimeVerifier: string; migrationVerifier: string }) {
  const sql = databaseBootstrapSql(input);
  await transaction(db, async client => {
    await client.query("SELECT pg_advisory_xact_lock(hashtext('connecthub:roles'))");
    await client.query(sql);
  });
}
export async function assertRuntimeDatabaseRole(db: Database) {
  const role = (await db.query(`SELECT current_schema() AS schema,current_user AS name,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,
    has_database_privilege(current_user,current_database(),'CREATE') AS database_create,
    EXISTS(SELECT 1 FROM pg_roles r WHERE (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls) AND pg_has_role(current_user,r.oid,'MEMBER')) AS privileged_member,
    has_schema_privilege(current_user,'connecthub','CREATE') AS schema_create,
    pg_has_role(current_user,'connecthub_owner','MEMBER') AS owner_member,
    has_table_privilege(current_user,'connecthub.schema_migrations','INSERT,UPDATE,DELETE') AS history_write
    FROM pg_roles WHERE rolname=current_user`)).rows[0];
  if (!role || role.schema !== 'connecthub' || role.name !== 'connecthub_app' || Object.entries(role).some(([name, value]) => name !== 'name' && value === true)) throw new Error('API requires the restricted connecthub_app database role');
}
