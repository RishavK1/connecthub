import { transaction, ownedProject, audit, type Database } from '../../../../../packages/database/src/index.ts';
import { provision } from '../../../../../packages/database/src/provision.ts';
import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { plans, type Plan } from '../../../../../packages/config/src/index.ts';

export async function effectivePlan(db: Database, workspaceId: string): Promise<Plan> {
  const result = await db.query(
    `SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now() AND verified_at IS NOT NULL
     AND state IN ('active','canceled','halted') LIMIT 1`, [workspaceId],
  );
  return result.rowCount ? 'pro' : 'free';
}
export function workspaceService(db: Database) {
  return {
    provision: (subject: string, displayName: string) => provision(db, subject, displayName),
    async me(principal: Principal) {
      const result = await db.query(
        `SELECT u.id,u.display_name,w.id AS workspace_id,w.name AS workspace_name,p.id AS default_project_id
         FROM users u JOIN workspaces w ON w.owner_user_id=u.id
         JOIN projects p ON p.workspace_id=w.id AND p.is_default
         WHERE u.id=$1 AND w.id=$2 AND u.deleted_at IS NULL AND w.state='active'`,
        [principal.userId, principal.workspaceId],
      );
      if (!result.rows[0]) throw new AppError('UNAUTHENTICATED', 'Workspace unavailable.', 401);
      const plan = await effectivePlan(db, principal.workspaceId);
      return { ...result.rows[0], plan, limits: plans[plan] };
    },
    async projects(principal: Principal) {
      return (await db.query('SELECT id,name,is_default,state,mode,created_at FROM projects WHERE workspace_id=$1 ORDER BY is_default DESC,created_at,id', [principal.workspaceId])).rows;
    },
    async createProject(principal: Principal, name: string) {
      return transaction(db, async client => {
        // Workspace lock serializes all cap-sensitive resource mutations.
        const owner = await client.query('SELECT id FROM workspaces WHERE id=$1 AND owner_user_id=$2 AND state=$3 FOR UPDATE', [principal.workspaceId, principal.userId, 'active']);
        if (!owner.rowCount) throw new AppError('NOT_FOUND', 'Workspace unavailable.', 404);
        const paid = await client.query("SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now() AND verified_at IS NOT NULL AND state IN ('active','canceled','halted') LIMIT 1", [principal.workspaceId]);
        const plan: Plan = paid.rowCount ? 'pro' : 'free';
        const count = await client.query("SELECT count(*)::int AS count FROM projects WHERE workspace_id=$1 AND state='active'", [principal.workspaceId]);
        if (count.rows[0].count >= plans[plan].projects) throw new AppError('LIMIT_EXCEEDED', 'Project limit reached. Upgrade or archive a non-default project.', 429);
        const result = await client.query('INSERT INTO projects(workspace_id,name) VALUES($1,$2) RETURNING id,name,is_default,state,mode', [principal.workspaceId, name]);
        await audit(client, principal, 'project.create', 'project', result.rows[0].id);
        return result.rows[0];
      });
    },
    async renameProject(principal: Principal, projectId: string, name: string) {
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const result = await client.query('UPDATE projects SET name=$1 WHERE workspace_id=$2 AND id=$3 RETURNING id,name', [name, principal.workspaceId, projectId]);
        await audit(client, principal, 'project.rename', 'project', projectId);
        return result.rows[0];
      });
    },
    async archiveProject(principal: Principal, projectId: string) {
      return transaction(db, async client => {
        const project = await ownedProject(client, principal, projectId, true);
        if (project.is_default) throw new AppError('CONFLICT', 'The default project cannot be archived.', 409);
        const accounts = await client.query("SELECT id FROM connected_accounts WHERE workspace_id=$1 AND project_id=$2 AND status IN ('active','needs_reauth','error') LIMIT 1", [principal.workspaceId, projectId]);
        if (accounts.rowCount) throw new AppError('CONFLICT', 'Disconnect project accounts before archiving.', 409);
        await client.query("UPDATE projects SET state='archived' WHERE workspace_id=$1 AND id=$2", [principal.workspaceId, projectId]);
        await client.query('UPDATE mcp_api_keys SET revoked_at=now() WHERE workspace_id=$1 AND project_id=$2 AND revoked_at IS NULL', [principal.workspaceId, projectId]);
        await audit(client, principal, 'project.archive', 'project', projectId);
        return { archived: true };
      });
    },
    async renameWorkspace(principal: Principal, name: string) {
      return transaction(db, async client => {
        const result = await client.query("UPDATE workspaces SET name=$1 WHERE id=$2 AND owner_user_id=$3 AND state='active' RETURNING id,name", [name, principal.workspaceId, principal.userId]);
        if (!result.rowCount) throw new AppError('NOT_FOUND', 'Workspace unavailable.', 404);
        await audit(client, principal, 'workspace.rename', 'workspace', principal.workspaceId);
        return result.rows[0];
      });
    },
    async requestDeletion(principal: Principal) {
      if (Date.now() - principal.authenticatedAt > 5 * 60_000) throw new AppError('UNAUTHENTICATED', 'Sign in again before deleting the workspace.', 401);
      return transaction(db, async client => {
        const workspace = await client.query("SELECT id FROM workspaces WHERE id=$1 AND owner_user_id=$2 AND state='active' FOR UPDATE", [principal.workspaceId, principal.userId]);
        if (!workspace.rowCount) throw new AppError('NOT_FOUND', 'Workspace unavailable.', 404);
        const activeBilling = await client.query("SELECT id FROM subscriptions WHERE workspace_id=$1 AND source='live' AND state IN ('active','pending','halted') AND NOT cancel_at_period_end LIMIT 1", [principal.workspaceId]);
        if (activeBilling.rowCount) throw new AppError('CONFLICT', 'Confirm subscription cancellation before deleting the workspace.', 409);
        await audit(client, principal, 'workspace.delete_requested', 'workspace', principal.workspaceId);
        await client.query("UPDATE workspaces SET state='deleting' WHERE id=$1", [principal.workspaceId]);
        await client.query('UPDATE users SET deleted_at=now() WHERE id=$1', [principal.userId]);
        await client.query('UPDATE mcp_api_keys SET revoked_at=COALESCE(revoked_at,now()) WHERE workspace_id=$1', [principal.workspaceId]);
        await client.query('UPDATE mcp_grants SET revoked_at=COALESCE(revoked_at,now()) WHERE workspace_id=$1', [principal.workspaceId]);
        await client.query("UPDATE connected_accounts SET status='revoked' WHERE workspace_id=$1", [principal.workspaceId]);
        await client.query("INSERT INTO deletion_jobs(workspace_id,state) VALUES($1,'pending') ON CONFLICT DO NOTHING", [principal.workspaceId]);
        return { state: 'deleting', message: 'Access disabled immediately. Bounded maintenance must complete credential removal; upstream revocation is not yet confirmed.' };
      });
    },
  };
}
