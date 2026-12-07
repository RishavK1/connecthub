import { transaction, type Database } from './index.ts';
import { AppError, type Principal } from '../../contracts/src/index.ts';

export async function provision(db: Database, subject: string, displayName: string): Promise<Principal> {
  // Returning users need no upsert. Avoid holding a user write lock while
  // waiting for a workspace lock: concurrent account/key transactions lock the
  // workspace then validate user foreign keys when writing audit events.
  const existing = (await db.query<{ user_id: string; workspace_id: string | null; deleted_at: Date | null; state: string | null; project_id: string | null }>(
    `SELECT u.id user_id,w.id workspace_id,u.deleted_at,w.state,p.id project_id FROM users u
     LEFT JOIN workspaces w ON w.owner_user_id=u.id
     LEFT JOIN projects p ON p.workspace_id=w.id AND p.is_default AND p.state='active'
     WHERE u.clerk_subject=$1`, [subject],
  )).rows[0];
  if (existing?.deleted_at || (existing?.state && existing.state !== 'active')) throw new AppError('FORBIDDEN', 'Account unavailable.', 403);
  if (existing?.workspace_id && existing.project_id) return { userId: existing.user_id, workspaceId: existing.workspace_id, subject, authenticatedAt: Date.now() };
  return transaction(db, async client => {
    const users = await client.query<{ id: string; deleted_at: Date | null }>(
      `INSERT INTO users(clerk_subject,display_name) VALUES($1,$2)
       ON CONFLICT(clerk_subject) DO UPDATE SET clerk_subject=EXCLUDED.clerk_subject RETURNING id,deleted_at`,
      [subject, displayName],
    );
    const user = users.rows[0]!;
    if (user.deleted_at) throw new AppError('FORBIDDEN', 'Account unavailable.', 403);
    const workspaces = await client.query<{ id: string; state: string }>(
      `INSERT INTO workspaces(owner_user_id,name) VALUES($1,$2)
       ON CONFLICT(owner_user_id) DO UPDATE SET owner_user_id=EXCLUDED.owner_user_id RETURNING id,state`,
      [user.id, 'Personal workspace'],
    );
    const workspace = workspaces.rows[0]!;
    if (workspace.state !== 'active') throw new AppError('FORBIDDEN', 'Workspace unavailable.', 403);
    await client.query(
      `INSERT INTO projects(workspace_id,name,is_default) VALUES($1,'Default',true)
       ON CONFLICT(workspace_id) WHERE is_default DO NOTHING`,
      [workspace.id],
    );
    return { userId: user.id, workspaceId: workspace.id, subject, authenticatedAt: Date.now() };
  });
}
