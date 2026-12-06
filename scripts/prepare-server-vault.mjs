import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { serverVaultKeys } from '../packages/config/src/index.ts';

const path='.env.vault';
const id=process.argv[2] || 'server-v1';
if(!/^server-[a-z0-9][a-z0-9-]{1,24}$/.test(id)) throw new Error('Use a server-prefixed key identifier');
if(existsSync(path)) {
  if(!lstatSync(path).isFile() || (lstatSync(path).mode & 0o077)!==0) throw new Error('Existing vault file must be regular and owner-only');
  const existing=parseEnv(readFileSync(path,'utf8'));
  serverVaultKeys(existing.SERVER_VAULT_KEYRING,existing.SERVER_VAULT_ACTIVE_KEY_ID);
  console.log('Existing server vault configuration preserved. No key generated, replaced or activated.');
} else {
  const keyring=JSON.stringify({[id]:randomBytes(32).toString('hex')});
  writeFileSync(path,`VAULT_BACKEND=server\nSERVER_VAULT_ACTIVE_KEY_ID=${id}\nSERVER_VAULT_KEYRING='${keyring}'\n`,{flag:'wx',mode:0o600});
  console.log('Server vault key generated into ignored owner-only .env.vault. Values suppressed. Running app unchanged. Keep an encrypted offline backup separate from database backups.');
}
