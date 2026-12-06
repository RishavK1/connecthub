import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
export function loadRootEnv(path = '.env') {
  const env = parseEnv(readFileSync(path, 'utf8'));
  // Parent process wins, including APP_MODE=production safety overrides.
  for (const [key, value] of Object.entries(env)) {
    if (process.env[key] === undefined) process.env[key] = value;
  }
  return process.env;
}
