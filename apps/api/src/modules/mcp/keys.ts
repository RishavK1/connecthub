import { createHash, randomBytes } from 'node:crypto';
import { AppError, type Principal, type ProjectPrincipal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { plans } from '../../../../../packages/config/src/index.ts';
import { implementedTools } from '../../../../../packages/integrations/src/registry.ts';
import { reconcileOwnerLimits } from '../billing/entitlements.ts';
export const keyHash = (token: string) => createHash('sha256').update(token).digest('hex');
export function keyService(db: Database, githubReadOnly = false) {
  const readTools = implementedTools.filter(tool => tool.toolkit === 'github' && tool.risk === 'read').map(tool => tool.slug);
  return {
    async create(principal: Principal, projectId: string, input: { label: string; allowWrite: boolean; allowedToolIds?: string[] | undefined; expiresInDays: number }) {
      if (githubReadOnly) {
        if (input.allowWrite || input.allowedToolIds?.some(slug => !readTools.includes(slug))) throw new AppError('FORBIDDEN', 'Only scoped GitHub read keys are enabled.', 403);
        input = { ...input, allowedToolIds: input.allowedToolIds ?? readTools };
      }
      if (input.allowedToolIds?.some(slug => !implementedTools.some(tool => tool.slug === slug))) throw new AppError('INVALID_INPUT', 'Unknown tool restriction.');
      const secret = randomBytes(32).toString('base64url');
      const token = `ch_mcp_${secret}`;
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const pro = await client.query("SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now() AND verified_at IS NOT NULL AND state IN ('active','canceled','halted') LIMIT 1", [principal.workspaceId]);
        const count = await client.query('SELECT count(*)::int AS count FROM mcp_api_keys WHERE workspace_id=$1 AND revoked_at IS NULL AND disabled_at IS NULL AND expires_at>now()', [principal.workspaceId]);
        if (count.rows[0].count >= plans[pro.rowCount ? 'pro' : 'free'].keys) throw new AppError('LIMIT_EXCEEDED', 'Active key limit reached. Revoke an unused key or upgrade.', 429);
        const result = await client.query(
          `INSERT INTO mcp_api_keys(workspace_id,project_id,user_id,public_prefix,hash,label,allowed_tool_ids,allow_write,expires_at)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(days=>$9)) RETURNING id,public_prefix,label,allow_write,expires_at`,
          [principal.workspaceId, projectId, principal.userId, `ch_mcp_${secret.slice(0, 8)}`, keyHash(token), input.label, input.allowedToolIds ? JSON.stringify(input.allowedToolIds) : null, input.allowWrite, input.expiresInDays],
        );
        await audit(client, principal, 'mcp_key.create', 'mcp_key', result.rows[0].id);
        return { ...result.rows[0], key: token, notice: 'Shown once. Store in client secure storage; never put in a URL.' };
      });
    },
    async rotate(principal: Principal, projectId: string, keyId: string, input: { label?: string | undefined; expiresInDays: number }) {
      const secret = randomBytes(32).toString('base64url');
      const token = `ch_mcp_${secret}`;
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const old = (await client.query<{ label: string; allow_write: boolean; allowed_tool_ids: string[] | null; revoked_at: Date | null; disabled_at: Date | null }>(
          'SELECT label,allow_write,allowed_tool_ids,revoked_at,disabled_at FROM mcp_api_keys WHERE workspace_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE',
          [principal.workspaceId, projectId, keyId],
        )).rows[0];
        if (!old) throw new AppError('NOT_FOUND', 'Key unavailable.', 404);
        if (githubReadOnly && (old.allow_write || !old.allowed_tool_ids || old.allowed_tool_ids.some(slug => !readTools.includes(slug)))) throw new AppError('FORBIDDEN', 'Create a new scoped read-only GitHub key instead.', 403);
        if (old.revoked_at || old.disabled_at) throw new AppError('CONFLICT', 'Only an active key can be rotated. Create a new key instead.', 409);
        const pro = await client.query("SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now() AND verified_at IS NOT NULL AND state IN ('active','canceled','halted') LIMIT 1", [principal.workspaceId]);
        const count = await client.query('SELECT count(*)::int AS count FROM mcp_api_keys WHERE workspace_id=$1 AND id<>$2 AND revoked_at IS NULL AND disabled_at IS NULL AND expires_at>now()', [principal.workspaceId, keyId]);
        if (count.rows[0].count >= plans[pro.rowCount ? 'pro' : 'free'].keys) throw new AppError('LIMIT_EXCEEDED', 'Active key limit reached. Revoke an unused key or upgrade.', 429);
        const result = await client.query(
          `INSERT INTO mcp_api_keys(workspace_id,project_id,user_id,public_prefix,hash,label,allowed_tool_ids,allow_write,expires_at)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(days=>$9)) RETURNING id,public_prefix,label,allow_write,expires_at`,
          [principal.workspaceId, projectId, principal.userId, `ch_mcp_${secret.slice(0, 8)}`, keyHash(token), input.label ?? old.label, old.allowed_tool_ids ? JSON.stringify(old.allowed_tool_ids) : null, old.allow_write, input.expiresInDays],
        );
        const revoked = await client.query('UPDATE mcp_api_keys SET revoked_at=now() WHERE workspace_id=$1 AND project_id=$2 AND id=$3 AND revoked_at IS NULL RETURNING id', [principal.workspaceId, projectId, keyId]);
        if (!revoked.rowCount) throw new AppError('CONFLICT', 'Key changed during rotation. No new key was issued.', 409);
        await audit(client, principal, 'mcp_key.rotate', 'mcp_key', result.rows[0].id);
        return { ...result.rows[0], key: token, rotatedFrom: keyId, notice: 'Shown once. The previous key is revoked immediately; update the client before retrying.' };
      });
    },
    async authenticate(token: string): Promise<ProjectPrincipal> {
      if (!/^ch_mcp_[A-Za-z0-9_-]{43}$/.test(token)) throw new AppError('UNAUTHENTICATED', 'MCP credential invalid. OAuth is not enabled in this build.', 401);
      const result = await db.query(
        `SELECT k.id,k.user_id,k.workspace_id,k.project_id,k.allow_write,k.allowed_tool_ids,u.clerk_subject FROM mcp_api_keys k
         JOIN projects p ON p.id=k.project_id AND p.workspace_id=k.workspace_id JOIN workspaces w ON w.id=k.workspace_id AND w.owner_user_id=k.user_id
         JOIN users u ON u.id=k.user_id WHERE k.hash=$1 AND k.revoked_at IS NULL AND k.disabled_at IS NULL AND k.expires_at>now()
         AND p.state='active' AND w.state='active' AND u.deleted_at IS NULL`, [keyHash(token)],
      );
      const key = result.rows[0];
      if (!key) throw new AppError('UNAUTHENTICATED', 'MCP credential expired, revoked or invalid.', 401);
      await reconcileOwnerLimits(db, { userId: key.user_id, workspaceId: key.workspace_id, subject: key.clerk_subject, authenticatedAt: Date.now() });
      const stillActive = await db.query(`SELECT k.id FROM mcp_api_keys k JOIN projects p ON p.id=k.project_id AND p.workspace_id=k.workspace_id
        WHERE k.id=$1 AND k.workspace_id=$2 AND k.revoked_at IS NULL AND k.disabled_at IS NULL AND k.expires_at>now() AND p.state='active'`, [key.id, key.workspace_id]);
      if (!stillActive.rowCount) throw new AppError('UNAUTHENTICATED', 'MCP key disabled by current plan limits. Review retained resources in the dashboard.', 401);
      await db.query('UPDATE mcp_api_keys SET last_used_at=now() WHERE id=$1 AND workspace_id=$2', [key.id, key.workspace_id]);
      return { userId: key.user_id, workspaceId: key.workspace_id, projectId: key.project_id, keyId: key.id, allowWrite: key.allow_write, allowedToolIds: key.allowed_tool_ids ?? undefined, subject: key.clerk_subject, authenticatedAt: Date.now() };
    },
    async list(principal: Principal, projectId: string) {
      await ownedProject(db, principal, projectId);
      return { items: (await db.query('SELECT id,public_prefix,label,allow_write,allowed_tool_ids,expires_at,revoked_at,disabled_at,last_used_at FROM mcp_api_keys WHERE workspace_id=$1 AND project_id=$2 ORDER BY (revoked_at IS NULL AND disabled_at IS NULL AND expires_at>now()) DESC,created_at DESC,id LIMIT 100', [principal.workspaceId, projectId])).rows, nextCursor: null };
    },
    async revoke(principal: Principal, projectId: string, keyId: string) {
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const result = await client.query('UPDATE mcp_api_keys SET revoked_at=COALESCE(revoked_at,now()) WHERE workspace_id=$1 AND project_id=$2 AND id=$3 RETURNING id', [principal.workspaceId, projectId, keyId]);
        if (!result.rowCount) throw new AppError('NOT_FOUND', 'Key unavailable.', 404);
        await audit(client, principal, 'mcp_key.revoke', 'mcp_key', keyId);
        return { revoked: true };
      });
    },
  };
}
