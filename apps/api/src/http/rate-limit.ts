import { createHash } from 'node:crypto';
import type { Redis } from 'ioredis';
import { AppError, type Principal } from '../../../../packages/contracts/src/index.ts';
const consume = `
local n=redis.call('INCR',KEYS[1])
if n==1 then redis.call('PEXPIRE',KEYS[1],60000) end
return n`;

export async function enforceDashboardRate(redis: Redis, principal: Principal, method: string, path: string) {
  const sensitive = method === 'POST' && /\/mcp-keys$/.test(path);
  const read = method === 'GET' || method === 'HEAD';
  const check = method === 'POST' && /\/connections\/[^/]+\/check$/.test(path);
  const bucket = check ? 'connection-check' : sensitive ? 'key-create' : read ? 'read' : 'mutate';
  const cap = check ? 6 : sensitive ? 20 : read ? 240 : 60;
  // Identity derives only from authenticated server state, never forwarded
  // headers, query parameters, or caller-selected project identifiers.
  const key = `dashboard:${principal.workspaceId}:${principal.userId}:${bucket}`;
  const count = Number(await redis.eval(consume, 1, key));
  if (count > cap) throw new AppError('RATE_LIMITED', 'Dashboard request limit reached. Retry in one minute.', 429);
}

// Bound requests to the external authorization verifier, including bad-token
// attempts. This shared Redis counter does not trust forwarded IP headers.
export async function enforceMcpOAuthVerificationRate(redis: Redis, resource: string) {
  const key = `mcp:oauth:verification:${createHash('sha256').update(resource).digest('hex')}`;
  if (Number(await redis.eval(consume, 1, key)) > 120) throw new AppError('RATE_LIMITED', 'OAuth verification capacity reached. Retry in one minute.', 429);
}
