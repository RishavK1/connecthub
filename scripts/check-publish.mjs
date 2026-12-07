import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { parseEnv } from 'node:util';

// Inspect exact staged bytes; do not trust working-tree ignores alone.
const paths=execFileSync('git',['ls-files','--cached','-z'],{encoding:'utf8'}).split('\0').filter(Boolean);
if(!paths.length) throw new Error('No code staged for publication');
const secrets=[];
for(const file of readdirSync('.').filter(name=>name==='.env'||(name.startsWith('.env.')&&name!=='.env.example'))) {
  if(!existsSync(file))continue;
  const env=parseEnv(readFileSync(file,'utf8'));
  for(const [name,value] of Object.entries(env)) {
    let publicLocalExample=false;
    if(/(?:DATABASE|REDIS).*URL/.test(name)) {try{publicLocalExample=['localhost','127.0.0.1','[::1]'].includes(new URL(value).hostname)&&['','connect'].includes(decodeURIComponent(new URL(value).password));}catch{}}
    if(/SECRET|MASTER_KEY|KEYRING|DATABASE_URL|DATABASE_MIGRATION_URL|REDIS_URL/.test(name)&&value.length>=16&&!publicLocalExample) secrets.push([name,value]);
    if(/(?:DATABASE|REDIS).*URL/.test(name)) {try{const password=decodeURIComponent(new URL(value).password);if(password.length>=16)secrets.push([`${name} password`,password]);}catch{}}
    if(name==='SERVER_VAULT_KEYRING'&&value) {for(const key of Object.values(JSON.parse(value)))if(typeof key==='string')secrets.push([name,key]);}
  }
}
const failures=[];
for(const path of paths) {
  if(/\.(md|mdx|log|tsbuildinfo|dump|zip|tgz|key|p12|pfx)$/i.test(path)||/(^|\/)(?:node_modules|\.local|\.next|dist|test-results|playwright-report|\.vercel|\.netlify)(\/|$)/.test(path)||path.startsWith('docs/')||path.includes('.DS_Store')||(/(^|\/)\.env(?:\.|$)/.test(path)&&path!=='.env.example')) failures.push(`${path}: excluded artifact`);
  const bytes=execFileSync('git',['show',`:${path}`],{maxBuffer:16*1024*1024});
  for(const [name,value] of secrets)if(bytes.includes(value))failures.push(`${path}: contains configured ${name}`);
  const text=bytes.toString('utf8');
  if(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|AKIA[A-Z0-9]{16}|sk_(?:test|live)_[A-Za-z0-9]{30,})\b/.test(text))failures.push(`${path}: credential-shaped literal`);
}
if(failures.length) {console.error([...new Set(failures)].join('\n'));process.exitCode=1;}
else console.log(`Publish check PASS: ${paths.length} staged files; no Markdown, local/build artifacts, private keys or configured secret values. Values suppressed. Targeted scan, not a full security audit.`);
