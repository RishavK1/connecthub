import { verifyToken } from '@clerk/backend';
import { z } from 'zod';
import type { Config } from '../../../../../packages/config/src/index.ts';
import { AppError } from '../../../../../packages/contracts/src/index.ts';
import { boundedHttp } from '../../../../../packages/integration-core/src/http.ts';
import type { ProviderHttp } from '../../../../../packages/integration-core/src/index.ts';

const session = z.object({ id: z.string().max(256), user_id: z.string().max(256), status: z.string().max(40), expire_at: z.number().int().positive() });
export function clerkDashboardVerifier(config: Pick<Config, 'CLERK_SECRET_KEY' | 'CLERK_ISSUER' | 'WEB_ORIGIN'>,
  boundary?: { verify: typeof verifyToken; sessions: ProviderHttp }) {
  const sessions = boundary?.sessions ?? boundedHttp({ base: 'https://api.clerk.com', allowedHosts: ['api.clerk.com'], token: config.CLERK_SECRET_KEY });
  return async (token: string) => {
    let claims;
    try { claims = await (boundary?.verify ?? verifyToken)(token, { secretKey: config.CLERK_SECRET_KEY,
      issuer: config.CLERK_ISSUER, authorizedParties: [config.WEB_ORIGIN] }); }
    catch { throw new AppError('UNAUTHENTICATED', 'Dashboard session invalid.', 401); }
    if (claims.iss !== config.CLERK_ISSUER || claims.azp !== config.WEB_ORIGIN ||
      typeof claims.sid !== 'string' || !/^sess_[A-Za-z0-9]{1,240}$/.test(claims.sid) ||
      typeof claims.sub !== 'string' || !/^user_[A-Za-z0-9]{1,240}$/.test(claims.sub)) {
      throw new AppError('UNAUTHENTICATED', 'Dashboard session required.', 401);
    }
    // JWT validity alone does not establish that the session is still active.
    // No revocation cache: every dashboard request checks authoritative state.
    let raw;
    try { raw = (await sessions.request({ method: 'GET', path: `/v1/sessions/${claims.sid}`, safeRead: true })).data; }
    catch { throw new AppError('UNAVAILABLE', 'Session verification unavailable. Retry after service recovery.', 503); }
    const current = session.safeParse(raw);
    if (!current.success || current.data.id !== claims.sid || current.data.user_id !== claims.sub ||
      current.data.status !== 'active' || current.data.expire_at <= Date.now()) {
      throw new AppError('UNAUTHENTICATED', 'Dashboard session expired or revoked.', 401);
    }
    return { subject: claims.sub, authenticatedAt: typeof claims.auth_time === 'number' && claims.auth_time <= Date.now() / 1000 ? claims.auth_time * 1000 : 0 };
  };
}
