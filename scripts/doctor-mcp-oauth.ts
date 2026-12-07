import { parseConfig } from '../packages/config/src/index.ts';
import { authorizationServerDiscovery } from '../apps/api/src/modules/mcp/discovery.ts';
import { mcpScope } from '../apps/api/src/modules/mcp/oauth.ts';
try {
  const config = parseConfig(process.env);
  if (config.APP_MODE !== 'live-test' || config.DEVELOPMENT_ACCESS !== 'github-read-only') throw new Error('Explicit owner-only development profile required');
  const metadata = await authorizationServerDiscovery(config)();
  if (!metadata.scopes_supported.includes(mcpScope)) { console.error('Required Clerk scope missing: mcp:tools. Configure the custom scope and assign it to the approved public client.'); process.exitCode = 1; }
  else console.log('Clerk issuer, same-origin token/authorization endpoints, authorization code, S256 and mcp:tools discovery: PASS.');
  if (!config.MCP_OAUTH_ENABLED) { console.error('MCP_OAUTH_ENABLED is false. Implementation staged; live OAuth not enabled.'); process.exitCode = 1; }
  if (!config.MCP_OAUTH_CLIENT_IDS) { console.error('MCP_OAUTH_CLIENT_IDS is missing. An explicit approved-client allowlist is required.'); process.exitCode = 1; }
  if (!process.exitCode) {
    const response = await fetch(`${config.API_ORIGIN}/.well-known/oauth-protected-resource/mcp`, { signal: AbortSignal.timeout(10000), redirect: 'error' });
    const value = await response.json() as { resource?: unknown; authorization_servers?: unknown; scopes_supported?: unknown };
    if (response.status !== 200 || value.resource !== config.CLERK_MCP_RESOURCE_URL || JSON.stringify(value.authorization_servers) !== JSON.stringify([config.CLERK_ISSUER]) || !Array.isArray(value.scopes_supported) || !value.scopes_supported.includes(mcpScope)) throw new Error();
    console.log('Hosted protected-resource discovery: PASS. A real client sign-in/consent/read/revoke test is still required; no token or user data requested by doctor.');
  }
} catch { console.error('MCP OAuth readiness failed. Check configured issuer, resource, approved-client IDs and hosted discovery. No secrets displayed.'); process.exitCode = 1; }
