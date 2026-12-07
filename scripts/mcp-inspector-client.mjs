import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

export const inspectorVersion = '2.18.0';
// Invoke the actual external client. Never put credentials in process arguments,
// forward the server's environment, or print raw client/provider output.
export function runInspector({ endpoint, key, method, tool, args }) {
  const url = new URL(endpoint);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname))) || url.username || url.password || url.search || url.hash || url.pathname !== '/mcp') throw new Error('Invalid canonical MCP endpoint');
  if (key !== undefined && !/^ch_mcp_[A-Za-z0-9_-]{43}$/.test(key)) throw new Error('Invalid MCP key');
  if (!['initialize', 'tools/list', 'tools/call'].includes(method) || (method === 'tools/call' && tool !== 'github_list_repositories')) throw new Error('Only bounded GitHub read verification is allowed');
  const installed = resolve('.local/mcp-inspector/node_modules/@modelcontextprotocol/inspector');
  if (JSON.parse(readFileSync(`${installed}/package.json`, 'utf8')).version !== inspectorVersion) throw new Error('Install the pinned Inspector version in .local/mcp-inspector');
  mkdirSync('.local', { recursive: true });
  const directory = mkdtempSync(resolve('.local/mcp-client-')); chmodSync(directory, 0o700);
  const config = `${directory}/config.json`;
  try {
    writeFileSync(config, JSON.stringify({ mcpServers: { connecthub: { type: 'streamable-http', url: endpoint, protocolEra: 'auto', headers: key ? { Authorization: `Bearer ${key}` } : {} } } }), { mode: 0o600, flag: 'wx' });
    const parameters = [`${installed}/clients/launcher/build/index.js`, '--cli', '--config', config, '--server', 'connecthub', '--stored-auth-only', '--format', 'json', '--connect-timeout', '20000', '--method', method];
    if (method === 'tools/call') {
      if (JSON.stringify(args) !== '{"limit":1}') throw new Error('Only limit1 repository read is allowed');
      parameters.push('--tool-name', tool, '--tool-args-json', JSON.stringify(args));
    }
    const result = spawnSync(process.execPath, parameters, { timeout: 45000, maxBuffer: 2 * 1024 * 1024,
      env: { PATH: process.env.PATH || '', NO_COLOR: '1', MCP_AUTO_OPEN_ENABLED: 'false', MCP_INSPECTOR_SECRET_STORE: 'memory', MCP_INSPECTOR_PERSIST_TOKENS: 'none', MCP_STORAGE_DIR: directory, MCP_CLIENT_CONFIG_PATH: `${directory}/client.json` }, encoding: 'utf8' });
    if (result.error || result.signal) throw new Error('External MCP client timed out or exceeded output bounds');
    let output = null;
    if (result.stdout.trim()) {
      try { output = JSON.parse(result.stdout); } catch { throw new Error('External MCP client returned invalid JSON'); }
    }
    // stderr can include provider/configuration details. Return only a stable,
    // allowlisted error code; never propagate arbitrary exception text.
    let errorCode = null;
    try {
      const parsed = JSON.parse(result.stderr.trim().split('\n').at(-1));
      if (['auth_required', 'unreachable', 'tool_not_found', 'tool_is_error', 'schema_unportable', 'rate_limited'].includes(parsed.error?.code)) errorCode = parsed.error.code;
    } catch { /* Diagnostics remain suppressed. Exit status is authoritative. */ }
    return { exitCode: result.status, output, errorCode };
  } finally { rmSync(directory, { recursive: true, force: true }); }
}
