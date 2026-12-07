import { randomUUID } from 'node:crypto';
import type { Redis } from 'ioredis';
import type { PoolClient } from 'pg';
import { AppError, type ProjectPrincipal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { plans } from '../../../../../packages/config/src/index.ts';
import { implementedTools } from '../../../../../packages/integrations/src/registry.ts';
import type { connectionService } from '../connections/service.ts';
import { effectivePlan } from '../workspaces/service.ts';
const acquireLua = `
local now=tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now)
if redis.call('ZCARD',KEYS[1])>=tonumber(ARGV[3]) then return 0 end
local n=redis.call('INCR',KEYS[2])
if n==1 then redis.call('PEXPIRE',KEYS[2],60000) end
if n>tonumber(ARGV[4]) then return -1 end
redis.call('ZADD',KEYS[1],now+60000,ARGV[2])
redis.call('PEXPIRE',KEYS[1],61000)
return 1`;
export async function reserveQuota(client: PoolClient, workspaceId: string, cap: number) {
  const result = await client.query(
    `INSERT INTO usage_months(workspace_id,month_start,admitted_count)
     VALUES($1,date_trunc('month',now() AT TIME ZONE 'UTC')::date,1)
     ON CONFLICT(workspace_id,month_start) DO UPDATE SET admitted_count=usage_months.admitted_count+1
     WHERE usage_months.admitted_count<$2 RETURNING admitted_count`, [workspaceId, cap],
  );
  if (!result.rowCount) throw new AppError('QUOTA_EXCEEDED', 'Monthly invocation cap reached. No automatic overage charge. Wait for the next UTC month or upgrade.', 429);
}
export function invocationService(db: Database, redis: Redis, connections: ReturnType<typeof connectionService>, source: 'fixture' | 'live' = 'fixture', githubReadOnly = false) {
  return {
    async invoke(principal: ProjectPrincipal, slug: string, args: unknown) {
      const tool = implementedTools.find(item => item.slug === slug);
      if (githubReadOnly && (!tool || tool.toolkit !== 'github' || tool.risk !== 'read')) throw new AppError('FORBIDDEN', 'Only GitHub reads are enabled in this development deployment.', 403);
      if (!tool) throw new AppError('FORBIDDEN', 'Tool is not enabled for this credential.', 403);
      const parsed = tool.schema.safeParse(args);
      if (!parsed.success) throw new AppError('INVALID_INPUT', 'Tool arguments do not match the input schema.');
      const limits = plans[await effectivePlan(db, principal.workspaceId)];
      const requestId = randomUUID();
      const started = Date.now();
      const leaseKey = `invocations:${principal.workspaceId}:${principal.userId}`;
      const lease = Number(await redis.eval(acquireLua, 2, leaseKey, `rate:${principal.workspaceId}:${principal.userId}`, Date.now(), requestId, limits.concurrency, limits.rate));
      if (lease !== 1) throw new AppError('RATE_LIMITED', lease === 0 ? 'Concurrent request limit reached. Retry when a request finishes.' : 'Request rate reached. Retry in one minute.', 429);
      let callId: string | undefined;
      let accountId: string | undefined;
      let credentialId: string | undefined;
      let credentialVersion: number | undefined;
      try {
        const admitted = await transaction(db, async client => {
          await ownedProject(client, principal, principal.projectId, true);
          if (Boolean(principal.keyId) === Boolean(principal.grantId)) throw new AppError('UNAUTHENTICATED', 'One MCP authorization is required.', 401);
          const key = principal.grantId ? await client.query(
            `SELECT id,false AS allow_write,NULL::jsonb AS allowed_tool_ids FROM mcp_grants
             WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND user_id=$4 AND revoked_at IS NULL AND expires_at>now()
             AND scopes ? 'mcp:tools' FOR UPDATE`,
            [principal.grantId,principal.workspaceId,principal.projectId,principal.userId],
          ) : await client.query(
            `SELECT id,allow_write,allowed_tool_ids FROM mcp_api_keys WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND user_id=$4
             AND revoked_at IS NULL AND disabled_at IS NULL AND expires_at>now() FOR UPDATE`,
            [principal.keyId, principal.workspaceId, principal.projectId, principal.userId],
          );
          const currentKey = key.rows[0];
          if (!currentKey) throw new AppError('UNAUTHENTICATED', 'MCP credential revoked or expired.', 401);
          if (currentKey.allowed_tool_ids && !currentKey.allowed_tool_ids.includes(slug)) throw new AppError('FORBIDDEN', 'Tool is not allowed by this key.', 403);
          const result = await client.query(
            `SELECT a.id AS account_id,a.credential_id,c.version AS credential_version,t.id AS tool_id,p.enabled,p.write_enabled,a.scopes
             FROM tools t JOIN project_tool_policies p ON p.tool_id=t.id
             JOIN project_defaults d ON d.workspace_id=p.workspace_id AND d.project_id=p.project_id AND d.toolkit_slug=t.toolkit_slug
              JOIN connected_accounts a ON a.id=d.connected_account_id AND a.workspace_id=d.workspace_id AND a.project_id=d.project_id AND a.toolkit_slug=d.toolkit_slug
              JOIN credentials c ON c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
             WHERE p.workspace_id=$1 AND p.project_id=$2 AND t.slug=$3 AND t.status='active' AND a.status='active'
              AND a.owner_user_id=$4 AND a.source=$5`,
            [principal.workspaceId, principal.projectId, slug, principal.userId, source],
          );
          const policy = result.rows[0];
          if (!policy?.enabled || (tool.risk === 'write' && (!policy.write_enabled || !currentKey.allow_write))) throw new AppError('FORBIDDEN', 'Tool is disabled or write access has not been explicitly enabled.', 403);
          if (tool.requiredPermissions.some(permission => !policy.scopes.includes(permission))) throw new AppError('PERMISSION_REQUIRED', 'Provider permission missing. Reconnect.', 403);
          const paid = await client.query("SELECT id FROM subscriptions WHERE workspace_id=$1 AND paid_through>now() AND verified_at IS NOT NULL AND state IN ('active','canceled','halted') LIMIT 1", [principal.workspaceId]);
          await reserveQuota(client, principal.workspaceId, plans[paid.rowCount ? 'pro' : 'free'].invocations);
          const call = await client.query(
            `INSERT INTO tool_calls(workspace_id,project_id,user_id,toolkit_slug,tool_id,version,request_id,status)
             VALUES($1,$2,$3,$7,$4,$5,$6,'reserved') RETURNING id`,
            [principal.workspaceId, principal.projectId, principal.userId, policy.tool_id, tool.version, requestId, tool.toolkit],
          );
          if (tool.risk === 'write') await audit(client, principal, 'tool.write_admitted', 'tool_call', call.rows[0].id);
          return { callId: call.rows[0].id as string, accountId: policy.account_id as string, credentialId: policy.credential_id as string, credentialVersion: policy.credential_version as number };
        });
        callId = admitted.callId;
        accountId = admitted.accountId;
        credentialId = admitted.credentialId;
        credentialVersion = admitted.credentialVersion;
        const context = await connections.providerContext(principal, principal.projectId, admitted.accountId, requestId, tool.toolkit);
        const result = await tool.execute(context, parsed.data);
        if (Buffer.byteLength(JSON.stringify(result)) > 1048576) throw new AppError('PROVIDER_ERROR', 'Provider result exceeds the limit.', 502);
        await transaction(db, async client => {
          await client.query("UPDATE tool_calls SET status='success',duration_ms=$1 WHERE id=$2 AND workspace_id=$3 AND status='reserved'", [Date.now() - started, callId, principal.workspaceId]);
          await client.query('UPDATE connected_accounts SET last_used_at=now() WHERE id=$1 AND workspace_id=$2 AND project_id=$3', [admitted.accountId, principal.workspaceId, principal.projectId]);
          if (tool.risk === 'write') await audit(client, principal, 'tool.write_completed', 'tool_call', callId!);
        });
        return result;
      } catch (error) {
        if (accountId && error instanceof AppError && error.code === 'RECONNECT_REQUIRED') {
          await db.query(
            `UPDATE connected_accounts a SET status='needs_reauth' FROM credentials c
              WHERE a.id=$1 AND a.workspace_id=$2 AND a.project_id=$3 AND a.owner_user_id=$4 AND a.status='active' AND a.source=$7
              AND a.credential_id=$5 AND c.id=a.credential_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id AND c.version=$6`,
            [accountId, principal.workspaceId, principal.projectId, principal.userId, credentialId, credentialVersion, source],
          );
        }
        if (callId) {
          const code = error instanceof AppError ? error.code : 'INTERNAL_ERROR';
          // Ambiguous writes stay conservatively charged and marked unknown.
          await db.query("UPDATE tool_calls SET status=$1,error_code=$2,duration_ms=$3 WHERE id=$4 AND workspace_id=$5 AND status='reserved'", [tool.risk === 'write' ? 'unknown' : 'error', code, Date.now() - started, callId, principal.workspaceId]);
          if (tool.risk === 'write') await audit(db, principal, 'tool.write_unknown_or_failed', 'tool_call', callId);
        }
        throw error;
      } finally { await redis.zrem(leaseKey, requestId); }
    },
  };
}
