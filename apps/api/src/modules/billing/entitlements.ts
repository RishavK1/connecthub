import type { PoolClient } from 'pg';
import { plans } from '../../../../../packages/config/src/index.ts';
import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { transaction, type Database } from '../../../../../packages/database/src/index.ts';
export async function reconcileOwnerLimits(db: Database, principal: Principal) {
  return transaction(db, async client => {
    const owner = await client.query(`SELECT w.id FROM workspaces w JOIN users u ON u.id=w.owner_user_id
      WHERE w.id=$1 AND w.owner_user_id=$2 AND w.state='active' AND u.deleted_at IS NULL FOR UPDATE OF w`, [principal.workspaceId, principal.userId]);
    if (!owner.rowCount) throw new AppError('UNAUTHENTICATED', 'Workspace unavailable.', 401);
    return enforceResourceLimits(client, principal.workspaceId);
  });
}
// Caller holds the owning workspace row lock. Never delete resource data or
// restore write consent when a plan changes.
export async function enforceResourceLimits(client: PoolClient, workspaceId: string) {
  const paid = await client.query(`SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now()
    AND verified_at IS NOT NULL AND state IN ('active','canceled','halted') LIMIT 1`, [workspaceId]);
  const limits = plans[paid.rowCount ? 'pro' : 'free'];
  const projects = await client.query(`UPDATE projects p SET state='disabled' FROM (
    SELECT id,row_number() OVER(ORDER BY is_default DESC,created_at,id) AS n FROM projects
    WHERE workspace_id=$1 AND state='active') ranked WHERE p.id=ranked.id AND p.workspace_id=$1 AND ranked.n>$2 RETURNING p.id`, [workspaceId, limits.projects]);
  const accounts = await client.query(`UPDATE connected_accounts a SET status='disabled' FROM (
    SELECT a.id,p.state AS project_state,row_number() OVER(ORDER BY p.is_default DESC,a.created_at,a.id) AS n
    FROM connected_accounts a JOIN projects p ON p.id=a.project_id AND p.workspace_id=a.workspace_id
    WHERE a.workspace_id=$1 AND a.status IN ('active','needs_reauth','error')) ranked
    WHERE a.id=ranked.id AND a.workspace_id=$1 AND (ranked.n>$2 OR ranked.project_state<>'active') RETURNING a.id`, [workspaceId, limits.accounts]);
  const keys = await client.query(`UPDATE mcp_api_keys k SET disabled_at=now() FROM (
    SELECT k.id,p.state AS project_state,row_number() OVER(ORDER BY p.is_default DESC,k.created_at,k.id) AS n
    FROM mcp_api_keys k JOIN projects p ON p.id=k.project_id AND p.workspace_id=k.workspace_id
    WHERE k.workspace_id=$1 AND k.revoked_at IS NULL AND k.disabled_at IS NULL AND k.expires_at>now()) ranked
    WHERE k.id=ranked.id AND k.workspace_id=$1 AND (ranked.n>$2 OR ranked.project_state<>'active') RETURNING k.id`, [workspaceId, limits.keys]);
  await client.query(`UPDATE project_tool_policies p SET enabled=false,write_enabled=false,version=p.version+1
    FROM tools t,project_defaults d,connected_accounts a WHERE p.workspace_id=$1 AND t.id=p.tool_id AND t.risk='write'
    AND d.workspace_id=p.workspace_id AND d.project_id=p.project_id AND d.toolkit_slug=t.toolkit_slug
    AND a.id=d.connected_account_id AND a.workspace_id=d.workspace_id AND a.project_id=d.project_id AND a.status='disabled'
    AND (p.enabled OR p.write_enabled)`, [workspaceId]);
  return { plan: paid.rowCount ? 'pro' as const : 'free' as const, disabledProjects: projects.rowCount ?? 0, disabledAccounts: accounts.rowCount ?? 0, disabledKeys: keys.rowCount ?? 0 };
}
