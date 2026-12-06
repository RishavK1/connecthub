import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { AppError } from '../../../../../packages/contracts/src/index.ts';

export const demoIdentities = Object.freeze({
  alice: { subject: 'local:alice', name: 'Alice (local demo)' },
  bob: { subject: 'local:bob', name: 'Bob (local demo)' },
});
type Session = { sub: string; exp: number; iat: number; jti: string; type: 'dashboard-local' };
export function issueLocalSession(identity: keyof typeof demoIdentities, secret: string, now = Date.now()) {
  const session: Session = { sub: demoIdentities[identity].subject, exp: Math.floor(now / 1000) + 3600, iat: Math.floor(now / 1000), jti: randomBytes(32).toString('base64url'), type: 'dashboard-local' };
  const payload = Buffer.from(JSON.stringify(session)).toString('base64url');
  return `${payload}.${createHmac('sha256', Buffer.from(secret, 'hex')).update(payload).digest('base64url')}`;
}
export function verifyLocalSession(token: string, secret: string, now = Date.now()): Session {
  const denied = () => new AppError('UNAUTHENTICATED', 'Session expired or invalid. Sign in again.', 401);
  if (token.length > 2048) throw denied();
  const [payload, signature, extra] = token.split('.');
  if (!payload || !signature || extra !== undefined || !/^[A-Za-z0-9_-]+$/.test(signature)) throw denied();
  const expected = createHmac('sha256', Buffer.from(secret, 'hex')).update(payload).digest();
  const supplied = Buffer.from(signature, 'base64url');
  if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) throw denied();
  let data: Session;
  try { data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Session; } catch { throw denied(); }
  if (!Object.values(demoIdentities).some(v => v.subject === data.sub) || data.type !== 'dashboard-local' ||
      !Number.isSafeInteger(data.exp) || !Number.isSafeInteger(data.iat) || data.exp <= now / 1000 || data.iat > now / 1000 ||
      data.exp - data.iat !== 3600 || !/^[A-Za-z0-9_-]{43}$/.test(data.jti)) throw denied();
  return data;
}
