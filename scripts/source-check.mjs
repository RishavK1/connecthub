import { readdirSync, readFileSync } from 'node:fs';
const failures = [];
const ignored = new Set(['node_modules', '.local', '.next', 'dist', 'generated']);
function walk(directory) {
  for (const item of readdirSync(directory, { withFileTypes: true })) {
    if (ignored.has(item.name)) continue;
    const path = `${directory}/${item.name}`;
    if (item.isDirectory()) walk(path);
    else if (/\.(ts|tsx|mjs)$/.test(item.name)) {
      const text = readFileSync(path, 'utf8');
      if (/\b(?:TODO|FIXME)\b/.test(text)) failures.push(`${path}: unfinished marker`);
      if (/console\.(?:log|error|warn)\([^)]*(?:process\.env|Authorization|credential|\.token\b)/s.test(text)) failures.push(`${path}: potential secret logging`);
      if (/dangerouslySetInnerHTML/.test(text)) failures.push(`${path}: unsafe HTML`);
      if (path.startsWith('apps/web/') && /(?:database\/src|vault\/|LOCAL_SESSION_SECRET|RAZORPAY_KEY_SECRET)/.test(text)) failures.push(`${path}: server-only import/config in web`);
      if (path.startsWith('apps/web/') && path !== 'apps/web/proxy.ts' && /CLERK_SECRET_KEY/.test(text)) failures.push(`${path}: Clerk server secret outside the server proxy`);
      if (path.startsWith('apps/api/') && /from .*test-fixtures/.test(text) && !text.includes("config.APP_MODE === 'local'")) failures.push(`${path}: unguarded fixture import`);
    }
  }
}
for (const path of ['apps', 'packages', 'infra']) walk(path);
if (failures.length) { console.error(failures.join('\n')); process.exitCode = 1; }
else console.log('Source boundary checks passed. This is not a full security/lint audit.');
