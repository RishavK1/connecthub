import { readFileSync, readdirSync } from 'node:fs';
import { parseEnv } from 'node:util';
const profile = process.argv[2] || '.env';
if (!['.env', '.env.clerk', '.env.supabase', '.env.vault', '.env.netlify-github-api'].includes(profile)) throw new Error('Choose a supported ignored root environment profile.');
const env = parseEnv(readFileSync(profile, 'utf8'));
const values = Object.entries(env).filter(([key, value]) => /(?:SECRET|MASTER_KEY|DATABASE_URL|REDIS_URL)/.test(key) && value.length >= 16);
if (env.SERVER_VAULT_KEYRING) {
  const ring = JSON.parse(env.SERVER_VAULT_KEYRING);
  for (const [id, key] of Object.entries(ring)) {
    if (typeof key !== 'string' || !/^[a-f0-9]{64}$/.test(key)) throw new Error('Invalid vault scan input; values suppressed');
    values.push([`SERVER_VAULT_KEYRING ${id}`, key]);
  }
}
if (env.DATABASE_URL) {
  const password = decodeURIComponent(new URL(env.DATABASE_URL).password);
  if (password.length >= 16) values.push(['DATABASE_URL password', password]);
}
const failures = [];
let files = 0;
function scan(path) {
  for (const item of readdirSync(path, { withFileTypes: true })) {
    const name = `${path}/${item.name}`;
    if (item.isDirectory()) scan(name);
    else {
      files++;
      const bytes = readFileSync(name);
      for (const [key, value] of values) if (bytes.includes(value)) failures.push(`${name}: contains value of ${key}`);
    }
  }
}
scan('apps/web/.next/static');
if (failures.length) { console.error(failures.join('\n')); process.exitCode = 1; }
else console.log(`Browser artifact secret scan passed: ${files} files, ${values.length} configured secret values. Values never printed. This is a targeted scan, not proof against all leaks.`);
