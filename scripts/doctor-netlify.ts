import { randomBytes } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { resources } from '../apps/api/src/resources.ts';
import { checkNetlify } from './check-netlify.ts';
import { ConfigurationError, type Config } from '../packages/config/src/index.ts';
import { assertRuntimeDatabaseRole } from '../packages/database/src/roles.ts';

try {
  if (process.argv[2] && process.argv[2] !== 'github') throw new Error('Unknown hosted profile');
  const prefix = process.argv[2] === 'github' ? '.env.netlify-github' : '.env.netlify';
  for (const path of [`${prefix}-api`, `${prefix}-web`]) {
    if ((statSync(path).mode & 0o077) !== 0) throw new Error('Environment must be owner-only');
  }
  const api = parseEnv(readFileSync(`${prefix}-api`, 'utf8'));
  checkNetlify(parseEnv(readFileSync(`${prefix}-web`, 'utf8')), 'web');
  const config = checkNetlify(api, 'api') as Config;
  const deps = resources(config);
  const { db, redis } = deps;
  try {
    await assertRuntimeDatabaseRole(db);
    await db.query('SELECT 1');
    console.log('Restricted PostgreSQL role and verified TLS connection: PASS');
    await redis.connect();
    const key = `connecthub:diagnostic:${randomBytes(16).toString('hex')}`;
    // Unique non-user key, bounded lifetime; verifies the Lua/expiry operations used by admission.
    const result = await redis.eval("local n=redis.call('INCR',KEYS[1]); redis.call('EXPIRE',KEYS[1],10); return n", 1, key);
    if (Number(result) !== 1 || !(await redis.ttl(key) > 0)) throw new Error('Redis compatibility check failed');
    await redis.del(key);
    console.log('Authenticated TLS Redis and atomic Lua/expiry: PASS');
    console.log('Configuration and dependency checks passed. Deployment, login and provider access are not inferred.');
  } finally { await deps.close(); }
} catch (error) {
  console.error(error instanceof ConfigurationError ? error.message : 'Hosted development check failed; inspect configuration and service availability. Values suppressed.');
  process.exitCode = 1;
}
