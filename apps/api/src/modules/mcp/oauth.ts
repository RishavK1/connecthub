import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { Config } from '../../../../../packages/config/src/index.ts';
import { AppError, type Principal, type ProjectPrincipal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { boundedHttp } from '../../../../../packages/integration-core/src/http.ts';
import type { ProviderHttp } from '../../../../../packages/integration-core/src/index.ts';
import { reconcileOwnerLimits } from '../billing/entitlements.ts';

export const mcpScope = 'mcp:tools';
export const verifiedOAuthSchema = z.object({
  id: z.string().min(1).max(256), client_id: z.string().min(1).max(2048), object: z.literal('clerk_idp_oauth_access_token'),
  subject: z.string().regex(/^user_[A-Za-z0-9]{1,240}$/), scopes: z.array(z.string().max(256)).max(100),
  revoked: z.literal(false), expired: z.literal(false), expiration: z.number().int().positive(),
  act: z.never().optional(),
  aud: z.array(z.string().max(2048)).min(1).max(10),
});
export type VerifiedMcpOAuth = { subject: string; clientId: string; tokenId: string; expiresAt: number; scopes: string[]; issuer: string };
export type McpOAuthVerifier = (token: string) => Promise<VerifiedMcpOAuth>;
// Fixed Clerk backend verification checks the issuing instance and authoritative
// revocation on EVERY request, including JWT tokens. No session-token fallback.
export function clerkMcpVerifier(config: Pick<Config, 'CLERK_SECRET_KEY' | 'CLERK_ISSUER' | 'CLERK_MCP_RESOURCE_URL'>, boundary?: ProviderHttp): McpOAuthVerifier {
  return async token => {
    if (token.length > 16384 || !/^(?:oat_[A-Za-z0-9_-]+|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.test(token)) throw new AppError('UNAUTHENTICATED', 'An MCP OAuth access token is required.', 401);
    if (token.includes('.')) {
      // The fixed Clerk backend verifies the signature and current token state.
      // These are additional rejection checks, never an identity fallback.
      try {
        const parts = token.split('.');
        const header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8'));
        const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8'));
        if (!['at+jwt', 'application/at+jwt'].includes(header.typ) || payload.iss !== config.CLERK_ISSUER) throw new Error();
      } catch { throw new AppError('UNAUTHENTICATED', 'A resource-specific OAuth access token from the configured issuer is required.', 401); }
    }
    const http = boundary ?? boundedHttp({ base: 'https://api.clerk.com', allowedHosts: ['api.clerk.com'], token: config.CLERK_SECRET_KEY, deadline: Date.now() + 5000, maxBytes: 65536, clerkTokenVerification: true });
    let raw;
    try { raw = (await http.request({ method: 'POST', path: '/v1/oauth_applications/access_tokens/verify', body: { access_token: token }, safeRead: false })).data; }
    catch (error) {
      if (error instanceof AppError && error.code === 'UNAUTHENTICATED') throw new AppError('UNAUTHENTICATED', 'OAuth token invalid or revoked.', 401);
      throw new AppError('UNAVAILABLE', 'OAuth verification unavailable. Retry without replacing your token.', 503);
    }
    const result = verifiedOAuthSchema.safeParse(raw);
    if (!result.success) throw new AppError('UNAUTHENTICATED', 'OAuth access token invalid, expired or revoked.', 401);
    // Clerk's REST fields are epoch milliseconds; accept documented seconds too
    // while independently enforcing an absolute unexpired, bounded timestamp.
    const value = result.data;
    const expiresAt = value.expiration < 1e12 ? value.expiration * 1000 : value.expiration;
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now() || expiresAt > Date.now() + 366 * 86400000 || value.aud.length !== 1 || value.aud[0] !== config.CLERK_MCP_RESOURCE_URL) throw new AppError('UNAUTHENTICATED', 'OAuth token was not issued for this MCP resource or has expired.', 401);
    if (!value.scopes.includes(mcpScope)) throw new AppError('PERMISSION_REQUIRED', 'OAuth scope mcp:tools is required.', 403);
    return { subject: value.subject, clientId: value.client_id, tokenId: value.id, expiresAt, scopes: [mcpScope], issuer: config.CLERK_ISSUER };
  };
}

export function mcpOAuthService(db: Database, config: Pick<Config, 'MCP_OAUTH_ENABLED' | 'MCP_OAUTH_CLIENT_IDS' | 'CLERK_ISSUER' | 'CLERK_MCP_RESOURCE_URL' | 'DEVELOPMENT_OWNER_SUBJECTS'>, verify: McpOAuthVerifier) {
  const clients = config.MCP_OAUTH_CLIENT_IDS.split(',').map(value => value.trim()).filter(Boolean);
  return {
    async authenticate(token: string): Promise<ProjectPrincipal> {
      if (!config.MCP_OAUTH_ENABLED) throw new AppError('UNAUTHENTICATED', 'MCP OAuth is disabled. Use a scoped key.', 401);
      const verified = await verify(token);
      if (verified.issuer !== config.CLERK_ISSUER || !verified.scopes.includes(mcpScope) || verified.expiresAt <= Date.now()) throw new AppError('UNAUTHENTICATED', 'OAuth authorization invalid.', 401);
      if (!clients.includes(verified.clientId)) throw new AppError('FORBIDDEN', 'This OAuth client is not approved for this deployment.', 403);
      const owners = config.DEVELOPMENT_OWNER_SUBJECTS.split(',').filter(Boolean);
      if (owners.length && !owners.includes(verified.subject)) throw new AppError('FORBIDDEN', 'This development deployment is restricted to its owner.', 403);
      // OAuth cannot create users/workspaces. Complete dashboard onboarding first.
      const row = (await db.query<{ user_id: string; workspace_id: string; project_id: string }>(
        `SELECT u.id user_id,w.id workspace_id,p.id project_id FROM users u JOIN workspaces w ON w.owner_user_id=u.id
         JOIN projects p ON p.workspace_id=w.id AND p.is_default AND p.state='active'
         WHERE u.clerk_subject=$1 AND u.deleted_at IS NULL AND w.state='active'`, [verified.subject],
      )).rows[0];
      if (!row) throw new AppError('UNAUTHENTICATED', 'Sign in to the dashboard and create your workspace first.', 401);
      const owner = { userId: row.user_id, workspaceId: row.workspace_id, subject: verified.subject, authenticatedAt: 0 };
      await reconcileOwnerLimits(db, owner);
      const grant = await transaction(db, async client => {
        await ownedProject(client, owner, row.project_id, true);
        const existing = (await client.query<{ id: string; revoked_at: Date | null }>(
          'SELECT id,revoked_at FROM mcp_grants WHERE workspace_id=$1 AND project_id=$2 AND user_id=$3 AND issuer=$4 AND client_id=$5 FOR UPDATE',
          [row.workspace_id,row.project_id,row.user_id,config.CLERK_ISSUER,verified.clientId],
        )).rows[0];
        if (existing?.revoked_at) throw new AppError('FORBIDDEN', 'This OAuth client is blocked locally. Remove its authorization at Clerk; reconnection requires operator review.', 403);
        const result = await client.query<{ id: string }>(
          `INSERT INTO mcp_grants(workspace_id,project_id,user_id,issuer,client_id,token_reference_hash,scopes,expires_at,last_used_at)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()) ON CONFLICT(workspace_id,project_id,user_id,issuer,client_id)
           DO UPDATE SET expires_at=GREATEST(mcp_grants.expires_at,EXCLUDED.expires_at),token_reference_hash=EXCLUDED.token_reference_hash,last_used_at=now()
           WHERE mcp_grants.revoked_at IS NULL RETURNING id`,
          [row.workspace_id,row.project_id,row.user_id,config.CLERK_ISSUER,verified.clientId,createHash('sha256').update(token).digest('hex'),JSON.stringify([mcpScope]),new Date(verified.expiresAt)],
        );
        if (!result.rows[0]) throw new AppError('FORBIDDEN', 'OAuth client blocked.', 403);
        if (!existing) await audit(client, owner, 'mcp_oauth.connect', 'mcp_grant', result.rows[0].id);
        return result.rows[0].id;
      });
      return { ...owner, projectId: row.project_id, grantId: grant, allowWrite: false };
    },
    async list(principal: Principal) {
      const items = await db.query(`SELECT id,project_id,client_id,scopes,expires_at,revoked_at,last_used_at FROM mcp_grants
        WHERE workspace_id=$1 AND user_id=$2 ORDER BY (revoked_at IS NULL) DESC,last_used_at DESC NULLS LAST,id LIMIT 100`, [principal.workspaceId,principal.userId]);
      return { enabled: config.MCP_OAUTH_ENABLED, resource: config.CLERK_MCP_RESOURCE_URL, scope: mcpScope, items: items.rows };
    },
    async revoke(principal: Principal, grantId: string) {
      return transaction(db, async client => {
        const row = (await client.query<{ project_id: string }>('SELECT project_id FROM mcp_grants WHERE id=$1 AND workspace_id=$2 AND user_id=$3', [grantId,principal.workspaceId,principal.userId])).rows[0];
        if (!row) throw new AppError('NOT_FOUND', 'OAuth client unavailable.', 404);
        await ownedProject(client, principal, row.project_id, true);
        await client.query('UPDATE mcp_grants SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1 AND workspace_id=$2 AND user_id=$3', [grantId,principal.workspaceId,principal.userId]);
        await audit(client, principal, 'mcp_oauth.revoke_client', 'mcp_grant', grantId);
        return { revoked: true, upstreamRevoked: false, notice: 'OAuth client blocked locally, including refreshed tokens. Remove its authorization at Clerk to stop upstream refresh. Reconnection requires operator review.' };
      });
    },
  };
}
