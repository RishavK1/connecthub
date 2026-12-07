import { createHash } from 'node:crypto';
import type { Redis } from 'ioredis';
import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import type { Config } from '../../../../../packages/config/src/index.ts';
import type { Database } from '../../../../../packages/database/src/index.ts';
import { provision } from '../../../../../packages/database/src/provision.ts';
import { demoIdentities, issueLocalSession, verifyLocalSession } from './local.ts';
import { clerkDashboardVerifier } from './clerk.ts';

export function bearer(raw: string | undefined) {
  if (!raw || !/^Bearer [^\s,]+$/.test(raw) || raw.length > 16_384) throw new AppError('UNAUTHENTICATED', 'A single bearer credential is required.', 401);
  return raw.slice(7);
}
export function identityService(config: Config, db: Database, redis: Redis) {
  const verifyDashboard = config.APP_MODE === 'local' ? undefined : clerkDashboardVerifier(config);
  return {
    async demoSignIn(identity: keyof typeof demoIdentities) {
      if (config.APP_MODE !== 'local') throw new AppError('NOT_FOUND', 'Route unavailable.', 404);
      const user = demoIdentities[identity];
      await provision(db, user.subject, user.name);
      return { token: issueLocalSession(identity, config.LOCAL_SESSION_SECRET), expiresIn: 3600, mode: 'local-demo' };
    },
    async authenticate(token: string): Promise<Principal> {
      if (token.startsWith('ch_mcp_')) throw new AppError('UNAUTHENTICATED', 'MCP keys cannot access the dashboard API.', 401);
      if (config.APP_MODE === 'local') {
        const session = verifyLocalSession(token, config.LOCAL_SESSION_SECRET);
        if (await redis.exists(`session:revoked:${createHash('sha256').update(session.jti).digest('hex')}`)) throw new AppError('UNAUTHENTICATED', 'Session revoked.', 401);
        const result = await db.query<{ user_id: string; workspace_id: string }>(
          `SELECT u.id AS user_id,w.id AS workspace_id FROM users u JOIN workspaces w ON w.owner_user_id=u.id
           WHERE u.clerk_subject=$1 AND u.deleted_at IS NULL AND w.state='active'`, [session.sub],
        );
        const owner = result.rows[0];
        if (!owner) throw new AppError('UNAUTHENTICATED', 'Workspace unavailable.', 401);
        return { userId: owner.user_id, workspaceId: owner.workspace_id, subject: session.sub, authenticatedAt: session.iat * 1000 };
      }
      const verified = await verifyDashboard!(token);
      if (config.DEVELOPMENT_ACCESS === 'github-read-only' && !config.DEVELOPMENT_OWNER_SUBJECTS.split(',').includes(verified.subject)) throw new AppError('FORBIDDEN', 'This development deployment is restricted to its owner.', 403);
      const principal = await provision(db, verified.subject, 'Account');
      return { ...principal, authenticatedAt: verified.authenticatedAt };
    },
    async logout(token: string) {
      if (config.APP_MODE !== 'local') throw new AppError('UNAVAILABLE', 'Sign out through the Clerk dashboard session control.', 503);
      const session = verifyLocalSession(token, config.LOCAL_SESSION_SECRET);
      await redis.set(`session:revoked:${createHash('sha256').update(session.jti).digest('hex')}`, '1', 'EX', Math.max(1, session.exp - Math.floor(Date.now() / 1000)));
      return { revoked: true };
    },
  };
}
