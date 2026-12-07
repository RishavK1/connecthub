import pg from 'pg';
import type { PoolClient, QueryResultRow } from 'pg';
import type { Principal } from '../../contracts/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';

export function createPool(connectionString: string, max = 12) {
  return new pg.Pool({ connectionString, max, connectionTimeoutMillis: 5_000, idleTimeoutMillis: 30_000, statement_timeout: 10_000, application_name: 'connecthub' });
}
export type Database = ReturnType<typeof createPool>;
export async function transaction<T>(db: Database, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}
export async function ownedProject(db: Database | PoolClient, principal: Principal, projectId: string, lock = false) {
  const result = await db.query<{ id: string; name: string; is_default: boolean; mode: 'direct' | 'discovery' }>(
    `SELECT p.id,p.name,p.is_default,p.mode FROM projects p
     JOIN workspaces w ON w.id=p.workspace_id JOIN users u ON u.id=w.owner_user_id
     WHERE p.id=$1 AND p.workspace_id=$2 AND w.owner_user_id=$3
     AND p.state='active' AND w.state='active' AND u.deleted_at IS NULL ${lock ? 'FOR UPDATE OF w,p' : ''}`,
    [projectId, principal.workspaceId, principal.userId],
  );
  if (!result.rows[0]) throw new AppError('NOT_FOUND', 'Project unavailable.', 404);
  return result.rows[0];
}
export async function audit(db: Database | PoolClient, principal: Principal, action: string, targetType: string, targetId: string | null = null) {
  await db.query('INSERT INTO audit_events(workspace_id,actor_id,action,target_type,target_id) VALUES($1,$2,$3,$4,$5)', [principal.workspaceId, principal.userId, action, targetType, targetId]);
}
export async function rows<T extends QueryResultRow>(db: Database, sql: string, values: unknown[] = []): Promise<T[]> {
  return (await db.query<T>(sql, values)).rows;
}
