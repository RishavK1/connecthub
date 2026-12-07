import { z } from 'zod';
import { authConfigCreateSchema, authConfigDisableSchema, confirmationSchema, demoSignInSchema, keyCreateSchema, keyRotateRequestSchema, nameSchema, projectCreateSchema, workspaceUpdateSchema } from './index.ts';
type Operation = { summary: string; security?: object[]; parameters?: object[]; requestBody?: object; responses: Record<string, object> };
export function managementOpenApi(origin: string) {
  const paths: Record<string, Record<string, Operation>> = {};
  const schemas = {
    demo: demoSignInSchema, project: projectCreateSchema, workspace: workspaceUpdateSchema, deleteWorkspace: confirmationSchema, key: keyCreateSchema,
    checkConnection: z.strictObject({}),
    disconnect: z.strictObject({ confirmation: z.literal('DISCONNECT') }), revoke: z.strictObject({ confirmation: z.literal('REVOKE KEY') }),
    rotateKey: keyRotateRequestSchema,
    revokeOAuth: z.strictObject({ confirmation: z.literal('REVOKE OAUTH CLIENT') }),
    authConfig: authConfigCreateSchema,
    disableAuthConfig: authConfigDisableSchema,
    billingCheckout: z.strictObject({ confirmation: z.literal('START CHECKOUT') }),
    billingVerify: z.strictObject({ subscriptionId: z.uuid(), paymentId: z.string().regex(/^pay_[A-Za-z0-9]{14}$/), signature: z.string().regex(/^[a-f0-9]{64}$/) }),
    billingCancel: z.strictObject({ subscriptionId: z.uuid(), confirmation: z.literal('CANCEL AT PERIOD END') }),
    billingSimulate: z.strictObject({ subscriptionId: z.uuid(), outcome: z.enum(['captured', 'failed']), confirmation: z.literal('SIMULATE PAYMENT') }),
    reconnectFixture: z.strictObject({ confirmation: z.enum(['RECONNECT FIXTURE', 'RECONNECT OAUTH']) }),
    oauthStart: z.strictObject({ installationId: z.number().int().min(0).max(2147483647).default(0) }),
    installation: z.strictObject({ installationId: z.number().int().positive().max(2147483647) }),
    archive: z.strictObject({ confirmation: z.literal('ARCHIVE PROJECT') }), fixture: z.strictObject({ label: nameSchema }),
    default: z.strictObject({ accountId: z.uuid() }),
    policy: z.strictObject({ mode: z.enum(['direct', 'discovery']), toolkit: z.enum(['github', 'notion', 'linear', 'slack', 'calendar', 'sheets', 'gmail', 'hubspot']).optional(), enabledTools: z.array(z.string().min(1).max(100)).max(48), writeTools: z.array(z.string().min(1).max(100)).max(16), acknowledgedAccountId: z.uuid().optional(), acknowledgedAccounts: z.array(z.strictObject({ toolkit: z.string().min(1).max(80), accountId: z.uuid() })).max(8).optional(), confirmWriteRisk: z.boolean().default(false) }),
  };
  function add(path: string, method: string, summary: string, schema?: keyof typeof schemas, publicRoute = false) {
    const params = [...path.matchAll(/\{([^}]+)\}/g)].map(match => ({ name: match[1], in: 'path', required: true, schema: { type: 'string', format: 'uuid' } }));
    const operation: Operation = {
      summary, security: publicRoute ? [] : [{ DashboardBearer: [] }], parameters: params,
      responses: {
        '200': { description: 'Successful operation; data envelope.', content: { 'application/json': { schema: { type: 'object', required: ['data'], properties: { data: {} }, additionalProperties: false } } } },
        ...Object.fromEntries([400, 401, 403, 404, 409, 413, 429, 503].map(code => [String(code), { description: 'Sanitized error; no secrets or provider payload.', content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } }])),
      },
    };
    if (schema) operation.requestBody = { required: true, content: { 'application/json': { schema: z.toJSONSchema(schemas[schema], { target: 'draft-2020-12', io: 'input' }) } } };
    (paths[path] ??= {})[method.toLowerCase()] = operation;
  }
  add('/v1/mcp-grants', 'GET', 'Owned OAuth clients and local access decisions; no tokens');
  add('/v1/mcp-grants/{grantId}', 'DELETE', 'Block this owner/client locally including refreshed tokens; upstream authorization remains', 'revokeOAuth');
  add('/health/live', 'GET', 'Process liveness', undefined, true);
  add('/health/ready', 'GET', 'Database/cache/migration readiness', undefined, true);
  for (const path of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-authorization-server']) {
    add(path, 'GET', 'Public OAuth discovery; unavailable until the approved-client OAuth profile is enabled', undefined, true);
    paths[path]!.get!.responses['200'] = { description: 'OAuth metadata document (not a management data envelope).', content: { 'application/json': { schema: { type: 'object' } } } };
  }
  add('/v1/local/sign-in', 'POST', 'Explicit local demo identity; nonlocal unavailable', 'demo', true);
  add('/v1/local/sign-out', 'POST', 'Revoke local dashboard session');
  add('/v1/me', 'GET', 'Current owner/workspace/default project/entitlements');
  add('/v1/connection-view', 'GET', 'Current owner connection page data in one authenticated request');
  paths['/v1/connection-view']!.get!.parameters = [{ name: 'toolkit', in: 'query', schema: { type: 'string', enum: ['github', 'notion', 'linear', 'slack', 'calendar', 'sheets', 'gmail', 'hubspot'] } }];
  add('/v1/projects/{projectId}/connections/github/installation', 'POST', 'Choose an accessible GitHub account from unexpired owner-bound choices and restart authorization', 'installation');
  add('/v1/workspace', 'GET', 'Current owned workspace');
  add('/v1/workspace', 'PATCH', 'Rename owned workspace', 'workspace');
  add('/v1/workspace', 'DELETE', 'Disable and queue owned workspace removal; recent sign-in required', 'deleteWorkspace');
  add('/v1/projects', 'GET', 'List owned projects');
  add('/v1/projects', 'POST', 'Create project under plan cap', 'project');
  add('/v1/projects/{projectId}', 'PATCH', 'Rename owned project', 'project');
  add('/v1/projects/{projectId}', 'DELETE', 'Archive non-default project after disconnecting accounts', 'archive');
  add('/v1/toolkits', 'GET', 'Search/filter catalog; unavailable entries are not implemented integrations');
  paths['/v1/toolkits']!.get!.parameters = [
    { name: 'q', in: 'query', schema: { type: 'string', maxLength: 200 } },
    { name: 'category', in: 'query', schema: { type: 'string', maxLength: 80 } },
    { name: 'connected', in: 'query', schema: { type: 'string', enum: ['true', 'false'], default: 'false' } },
    { name: 'sort', in: 'query', schema: { type: 'string', enum: ['popular', 'alphabetical'], default: 'popular' } },
    { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 100, default: 20 } },
    { name: 'cursor', in: 'query', schema: { type: 'string', pattern: '^\\d{1,6}$' } },
  ];
  add('/v1/toolkits/{slug}', 'GET', 'Integration metadata, schemas and unavailability reason');
  paths['/v1/toolkits/{slug}']!.get!.parameters = [{ name: 'slug', in: 'path', required: true, schema: { type: 'string', pattern: '^[a-z]+$' } }];
  add('/v1/projects/{projectId}/mcp-key-tools', 'GET', 'Read tools currently enabled for this owned project; choices for scoped MCP keys');
  add('/v1/projects/{projectId}/connections', 'GET', 'Own project accounts, never raw credentials');
  add('/v1/projects/{projectId}/local/github-fixture', 'POST', 'Connect a named HTTP fixture only, never real OAuth', 'fixture');
  add('/v1/projects/{projectId}/local/notion-fixture', 'POST', 'Connect a named Notion HTTP fixture only, never a real token', 'fixture');
  add('/v1/projects/{projectId}/local/linear-fixture', 'POST', 'Connect a named Linear HTTP fixture only, never a real token', 'fixture');
  add('/v1/projects/{projectId}/local/slack-fixture', 'POST', 'Connect a named Slack HTTP fixture only, never a real token', 'fixture');
  add('/v1/projects/{projectId}/local/calendar-fixture', 'POST', 'Connect a named Calendar HTTP fixture only, never real OAuth', 'fixture');
  add('/v1/projects/{projectId}/local/sheets-fixture', 'POST', 'Connect a named Sheets HTTP fixture only, never real OAuth', 'fixture');
  add('/v1/projects/{projectId}/local/gmail-fixture', 'POST', 'Connect a named Gmail HTTP fixture only, never real mail', 'fixture');
  add('/v1/projects/{projectId}/local/hubspot-fixture', 'POST', 'Connect a named HubSpot HTTP fixture only, never real CRM', 'fixture');
  add('/v1/projects/{projectId}/connections/{connectionId}/check', 'POST', 'Verify saved GitHub identity/installation/permissions without returning provider payload; six checks per minute per owner', 'checkConnection');
  add('/v1/projects/{projectId}/connections/{connectionId}', 'DELETE', 'Disable owned account access, delete credential and report truthful upstream revocation outcome', 'disconnect');
   add('/v1/projects/{projectId}/connections/{connectionId}/reconnect', 'POST', 'Reconnect local fixture or start account-bound OAuth for configured private live-test providers', 'reconnectFixture');
   add('/v1/projects/{projectId}/connections/{toolkit}/oauth/start', 'POST', 'Start state-bound OAuth only for configured profile-matched adapters; absent providers remain unavailable', 'oauthStart');
   paths['/v1/projects/{projectId}/connections/{toolkit}/oauth/start']!.post!.parameters = [
     { name: 'projectId', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } },
     { name: 'toolkit', in: 'path', required: true, schema: { type: 'string', enum: ['github', 'notion', 'linear', 'slack', 'calendar', 'sheets', 'gmail', 'hubspot'] } },
   ];
   add('/v1/oauth/callback/{toolkit}', 'GET', 'Consume one-time provider/owner-bound state, persist connection and redirect to fixed dashboard path', undefined, true);
   paths['/v1/oauth/callback/{toolkit}']!.get!.parameters = [
     { name: 'toolkit', in: 'path', required: true, schema: { type: 'string', enum: ['github', 'notion', 'linear', 'slack', 'calendar', 'sheets', 'gmail', 'hubspot'] } },
     { name: 'state', in: 'query', required: true, schema: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' } },
     { name: 'code', in: 'query', schema: { type: 'string', minLength: 1, maxLength: 512 } },
     { name: 'error', in: 'query', schema: { type: 'string', pattern: '^[a-zA-Z0-9_]{1,80}$' } },
   ];
   delete paths['/v1/oauth/callback/{toolkit}']!.get!.responses['200'];
   paths['/v1/oauth/callback/{toolkit}']!.get!.responses['303'] = { description: 'Fixed WEB_ORIGIN/app/connections?oauth=connected|reconnected. No provider token or authorization code forwarded.', headers: { Location: { schema: { type: 'string', format: 'uri' } } } };
  add('/v1/projects/{projectId}/defaults/github', 'PUT', 'Select owned GitHub fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/defaults/notion', 'PUT', 'Select owned Notion fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/defaults/linear', 'PUT', 'Select owned Linear fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/defaults/slack', 'PUT', 'Select owned Slack fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/defaults/calendar', 'PUT', 'Select owned Calendar fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/defaults/sheets', 'PUT', 'Select owned Sheets fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/defaults/gmail', 'PUT', 'Select owned Gmail fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/defaults/hubspot', 'PUT', 'Select owned HubSpot fixture account and reset write consent', 'default');
  add('/v1/projects/{projectId}/tool-policy', 'GET', 'Read project policy and default account');
  add('/v1/projects/{projectId}/tool-policy', 'PUT', 'Set allowlist and explicit write consent on selected account', 'policy');
  add('/v1/projects/{projectId}/mcp-keys', 'GET', 'List masked project keys');
  add('/v1/projects/{projectId}/mcp-keys', 'POST', 'Create scoped key; full value shown once', 'key');
  add('/v1/projects/{projectId}/mcp-keys/{keyId}/rotate', 'POST', 'Issue one replacement key and revoke the old key atomically; value shown once', 'rotateKey');
  add('/v1/projects/{projectId}/mcp-keys/{keyId}', 'DELETE', 'Revoke scoped key', 'revoke');
  add('/v1/projects/{projectId}/auth-configs', 'GET', 'List masked custom OAuth client configurations; secrets never returned');
  add('/v1/projects/{projectId}/auth-configs', 'POST', 'Store encrypted per-project custom OAuth client; secret never returned', 'authConfig');
  add('/v1/projects/{projectId}/auth-configs/{authConfigId}/disable', 'POST', 'Disable a custom OAuth client and delete its encrypted secret', 'disableAuthConfig');
  add('/v1/usage', 'GET', 'Actual local invocation metadata; seven/thirty day plan windows');
  paths['/v1/usage']!.get!.parameters = [
    { name: 'days', in: 'query', schema: { type: 'string', enum: ['7', '30'], default: '7' } },
    { name: 'project', in: 'query', schema: { type: 'string', format: 'uuid' } },
  ];
  add('/v1/audit', 'GET', 'Newest sanitized audit metadata (up to 100 rows)');
  add('/v1/billing', 'GET', 'Current persisted plan/records and explicit unavailable billing state');
  add('/v1/billing/checkout', 'POST', 'Prepare a local/provider checkout; not payment evidence', 'billingCheckout');
  add('/v1/billing/verify', 'POST', 'Verify authoritative captured payment and paid subscription invoice', 'billingVerify');
  add('/v1/billing/cancel', 'POST', 'Schedule cancellation at the end of the verified paid period', 'billingCancel');
  add('/v1/local/billing/simulate', 'POST', 'Local-only payment simulation; never available in live profiles', 'billingSimulate');
  return {
    openapi: '3.1.0',
    info: { title: 'ConnectHub implemented management API', version: '0.1.0', description: 'Local fixtures and private live-test management. Public production remains gated. No standalone tool invocation REST API. MCP uses the official SDK at /mcp with scoped keys or explicitly enabled approved-client OAuth. OAuth access is read-only and bound to the existing owner default project. Provider OAuth requires configured profile-matched platform credentials. Private billing uses Razorpay test mode only. Dashboard mutations require the exact configured Origin header.' },
    servers: [{ url: origin }],
    paths,
    components: {
      securitySchemes: { DashboardBearer: { type: 'http', scheme: 'bearer', description: 'Dashboard session only. MCP opaque keys and provider tokens are rejected.' } },
      schemas: { Error: { type: 'object', required: ['error'], additionalProperties: false, properties: { error: { type: 'object', required: ['code', 'message', 'requestId'], additionalProperties: false, properties: { code: { type: 'string' }, message: { type: 'string' }, requestId: { type: 'string', format: 'uuid' } } } } } },
    },
  };
}
