import { Redis } from 'ioredis';
import { createPool } from '../../../packages/database/src/index.ts';
import type { Config } from '../../../packages/config/src/index.ts';

export function resources(config: Config) {
  const db = createPool(config.DATABASE_URL, config.AUTH_HOSTING === 'netlify' ? 2 : 12);
  const redis = new Redis(config.REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1, connectTimeout: 3_000, commandTimeout: 3_000, enableOfflineQueue: false });
  redis.on('error', () => { /* Health/request boundaries report sanitized availability only. */ });
  return { db, redis, async close() { redis.disconnect(); await db.end(); } };
}
