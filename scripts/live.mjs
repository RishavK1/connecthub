import { lstatSync, readFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { loadRootEnv } from './root-env.mjs';
import { parseConfig } from '../packages/config/src/index.ts';
import { implementedTools } from '../packages/integrations/src/registry.ts';

let client;
try {
  loadRootEnv();
  const config = parseConfig(process.env);
  if (config.APP_MODE !== 'live-test' || process.env.CONFIRM_LIVE_READ !== 'AUTHORIZED TEST ACCOUNT READ') throw new Error();
  const tool = implementedTools.find(item => item.slug === (process.env.LIVE_TEST_TOOL || 'github_list_repositories'));
  if (!tool || tool.risk !== 'read') throw new Error();
  const privateFile = (path, maximum) => {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > maximum || (stat.mode & 0o077) ||
        (process.getuid && stat.uid !== process.getuid())) throw new Error();
    return readFileSync(path, 'utf8');
  };
  const key = privateFile(process.env.LIVE_TEST_KEY_FILE || '.local/live-test.key', 256).trim();
  if (!/^ch_mcp_[A-Za-z0-9_-]{43}$/.test(key)) throw new Error();
  const args = process.env.LIVE_TEST_ARGUMENTS_FILE ? JSON.parse(privateFile(process.env.LIVE_TEST_ARGUMENTS_FILE, 262144)) : { limit: 1 };
  const validated = tool.schema.safeParse(args);
  if (!validated.success) throw new Error();
  client = new Client({ name: 'connecthub-authorized-live-read', version: '0.1.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${config.API_ORIGIN}/mcp`), {
    requestInit: { headers: { Authorization: `Bearer ${key}` }, signal: AbortSignal.timeout(20000) },
  }));
  const visible = (await client.listTools()).tools;
  if (!visible.some(item => item.name === tool.slug)) throw new Error();
  const result = await client.callTool({ name: tool.slug, arguments: validated.data });
  if (result.isError) throw new Error();
  console.log(`Authorized live read completed: ${tool.slug}. Provider results and credentials suppressed. This verifies only this read, not OAuth lifecycle, writes, billing or launch readiness.`);
} catch {
  console.error('Live read not completed. Requires APP_MODE=live-test, CONFIRM_LIVE_READ="AUTHORIZED TEST ACCOUNT READ", a private LIVE_TEST_KEY_FILE and a configured read tool. Check doctor and account permissions. No write or payment is attempted by this command; credentials and provider data are suppressed.');
  process.exitCode = 1;
} finally { await client?.close(); }
