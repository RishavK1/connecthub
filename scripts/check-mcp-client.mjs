import { lstatSync, readFileSync } from 'node:fs';
import { loadRootEnv } from './root-env.mjs';
import { parseConfig } from '../packages/config/src/index.ts';
import { runInspector, inspectorVersion } from './mcp-inspector-client.mjs';

let stage = 'configuration';
try {
  if (!process.env.APP_MODE) loadRootEnv();
  const config = parseConfig(process.env);
  if (config.APP_MODE !== 'local' && (config.APP_MODE !== 'live-test' || process.env.CONFIRM_LIVE_READ !== 'AUTHORIZED TEST ACCOUNT READ')) throw new Error();
  stage = 'private key file';
  const path = process.env.LIVE_TEST_KEY_FILE || '.local/live-test.key';
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 256 || (stat.mode & 0o077) || (process.getuid && stat.uid !== process.getuid())) throw new Error();
  const key = readFileSync(path, 'utf8').trim();
  const endpoint = `${config.API_ORIGIN}/mcp`;
  for (const method of ['initialize', 'tools/list', 'tools/call']) {
    stage = method;
    const response = runInspector({ endpoint, key, method, tool: 'github_list_repositories', args: { limit: 1 } });
    if (response.exitCode !== 0) throw new Error();
    const result = response.output?.result ?? response.output;
    if (method === 'initialize') {
      if (!['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05', '2024-10-07'].includes(result?.protocolVersion) || result?.serverInfo?.name !== 'ConnectHub') throw new Error();
      console.log(`MCP Inspector ${inspectorVersion}: initialized Streamable HTTP, protocol ${result.protocolVersion}.`);
    }
    if (method === 'tools/list' && (!Array.isArray(result?.tools) || !result.tools.some(tool => tool.name === 'github_list_repositories'))) throw new Error();
    if (method === 'tools/call' && (!Array.isArray(result?.content) || result.isError)) throw new Error();
  }
  console.log('External client tool discovery and bounded GitHub repository read PASS. Credentials and provider results suppressed. This command does not revoke the supplied key.');
} catch {
  console.error(`External client check failed at ${stage}. Install MCP Inspector2.18.0 in .local/mcp-inspector; use a private owner-only LIVE_TEST_KEY_FILE and an enabled GitHub read connection. Nonlocal checks require the authorized live-test profile and CONFIRM_LIVE_READ="AUTHORIZED TEST ACCOUNT READ". No credentials or provider results displayed.`);
  process.exitCode = 1;
}
