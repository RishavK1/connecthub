import 'reflect-metadata';
import { Module } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { Config } from '../../../packages/config/src/index.ts';
import { AppError, authConfigCreateSchema, authConfigDisableSchema, confirmationSchema, demoSignInSchema, idSchema, keyCreateSchema, keyRotateRequestSchema, nameSchema, parseInput, projectCreateSchema, workspaceUpdateSchema } from '../../../packages/contracts/src/index.ts';
import { ownedProject } from '../../../packages/database/src/index.ts';
import { resources } from './resources.ts';
import { identityService, bearer } from './modules/identity/service.ts';
import { workspaceService } from './modules/workspaces/service.ts';
import { registryService } from './modules/registry/service.ts';
import { connectionService } from './modules/connections/service.ts';
import { keyService } from './modules/mcp/keys.ts';
import { policyService } from './modules/mcp/policy.ts';
import { invocationService } from './modules/usage/admission.ts';
import { authorizationServerDiscovery } from './modules/mcp/discovery.ts';
import { clerkMcpVerifier, mcpOAuthService, mcpScope, type McpOAuthVerifier } from './modules/mcp/oauth.ts';
import { mcpGateway } from './modules/mcp/gateway.ts';
import { usageService } from './modules/usage/service.ts';
import { inspectRequest, readBody, readRawBody } from './http/input.ts';
import { enforceDashboardRate, enforceMcpOAuthVerificationRate } from './http/rate-limit.ts';
import { providerOAuthService, type OAuthBinding } from './modules/oauth/service.ts';
import { authConfigService } from './modules/auth-configs/service.ts';
import { applicationRuntime, localResource } from './runtime.ts';
import { reconcileOwnerLimits } from './modules/billing/entitlements.ts';
import { paymentId as billingPaymentId } from './modules/billing/contracts.ts';

class ApplicationModule {}
Module({})(ApplicationModule);
function send(res: ServerResponse, status: number, body: unknown) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(body));
}
export async function createApplication(config: Config, options: { oauthBindings?: readonly OAuthBinding[]; mcpOAuthVerifier?: McpOAuthVerifier } = {}) {
  // A live-test profile supports real accounts; public production remains a separate launch gate.
  if (config.APP_MODE === 'production') throw new AppError('UNAVAILABLE', 'Production startup is gated until MCP OAuth, deployment and launch verification pass.', 503);
  if (options.mcpOAuthVerifier && config.APP_MODE !== 'local') throw new Error('Injected MCP OAuth verification forbidden outside local fixtures');
  if (config.MCP_OAUTH_ENABLED && config.APP_MODE === 'local' && !options.mcpOAuthVerifier) throw new Error('Local OAuth tests require an explicit fixture verifier');
  const deps = resources(config);
  try { await deps.redis.connect(); }
  catch (error) { await deps.close(); throw error; }
  const identity = identityService(config, deps.db, deps.redis);
  const workspaces = workspaceService(deps.db);
  let runtime: Awaited<ReturnType<typeof applicationRuntime>>;
  try { runtime = await applicationRuntime(config, deps.db, options.oauthBindings); }
  catch (error) { await deps.close(); throw error; }
  const { vault, billing } = runtime;
  const registry = registryService(deps.db, { source: runtime.source, oauthProviders: runtime.bindings.map(binding => binding.adapter.provider), githubAppSlug: config.GITHUB_APP_SLUG });
  const providers = runtime.providers;
  const oauth = providerOAuthService(deps.db, deps.redis, vault,
    { apiOrigin: config.API_ORIGIN, mode: config.APP_MODE, bindings: runtime.bindings });
  const authConfigs = authConfigService(deps.db, vault);
  const connections = connectionService(config, deps.db, providers?.fixture, providers?.notionFixture, providers?.linearFixture,
    providers?.slackFixture, providers?.calendarFixture, providers?.sheetsFixture, providers?.gmailFixture, providers?.hubspotFixture, oauth, vault);
  const issuerDiscovery = authorizationServerDiscovery(config);
  const mcpOAuth = mcpOAuthService(deps.db, config, options.mcpOAuthVerifier ?? clerkMcpVerifier(config));
  const keys = keyService(deps.db, config.DEVELOPMENT_ACCESS === 'github-read-only');
  const policies = policyService(deps.db, runtime.source, config.DEVELOPMENT_ACCESS === 'github-read-only');
  const invocations = invocationService(deps.db, deps.redis, connections, runtime.source, config.DEVELOPMENT_ACCESS === 'github-read-only');
  const authenticator = { async authenticate(token: string) {
    if (token.startsWith('ch_mcp_')) return keys.authenticate(token);
    if (config.MCP_OAUTH_ENABLED) await enforceMcpOAuthVerificationRate(deps.redis, config.CLERK_MCP_RESOURCE_URL);
    return mcpOAuth.authenticate(token);
  } };
  const gateway = mcpGateway(deps.db, authenticator, policies, invocations, config.DEVELOPMENT_OWNER_SUBJECTS.split(',').filter(Boolean));
  const usage = usageService(deps.db, runtime.source);
  const app = await NestFactory.create(ApplicationModule, { logger: false, bodyParser: false, abortOnError: false });
  app.use(async (req: IncomingMessage, res: ServerResponse) => {
    const requestId = randomUUID();
    res.setHeader('X-Request-ID', requestId);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (config.APP_MODE === 'auth-test' || config.AUTH_HOSTING === 'netlify') res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    try {
      const url = inspectRequest(req, config.API_ORIGIN, config.APP_MODE === 'local');
      const origin = req.headers.origin;
      if (origin && origin !== config.WEB_ORIGIN) throw new AppError('FORBIDDEN', 'Origin not allowed.', 403);
      if (origin) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
      }
      if (req.method === 'OPTIONS') {
        res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Authorization,Content-Type');
        res.statusCode = 204; res.end(); return;
      }
      const path = url.pathname;
      if (config.APP_MODE !== 'local' && /(?:^\/v1\/local\/|\/local\/)/.test(path)) throw new AppError('NOT_FOUND', 'Route unavailable.', 404);
      if (req.method === 'POST' && path === '/v1/webhooks/razorpay') {
        if (!/^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/i.test(req.headers['content-type'] ?? '')) throw new AppError('INVALID_INPUT', 'UTF-8 JSON content type required.', 415);
        const signature = req.headers['x-razorpay-signature'];
        const eventId = req.headers['x-razorpay-event-id'];
        if (typeof signature !== 'string' || typeof eventId !== 'string') throw new AppError('FORBIDDEN', 'Webhook signature and event identifier required.', 403);
        const received = await billing.receiveWebhook(await readRawBody(req), signature, eventId);
        send(res, 200, { data: received }); return;
      }
      if (req.method === 'GET' && /^\/v1\/oauth\/callback\/(github|notion|linear|slack|calendar|sheets|gmail|hubspot)$/.test(path)) {
        const counter = await deps.redis.eval("local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],60) end; return n", 1, `oauth:callback:${req.socket.remoteAddress ?? 'unknown'}`);
        if (Number(counter) > 60) throw new AppError('RATE_LIMITED', 'Too many authorization callbacks. Retry later.', 429);
        const input = parseInput(z.strictObject({
          state: z.string().regex(/^[A-Za-z0-9_-]{43}$/), code: z.string().min(1).max(512).optional(),
          error: z.string().regex(/^[a-zA-Z0-9_]{1,80}$/).optional(),
          error_description: z.string().max(1024).optional(),
          // RFC 9207 issuer identification: never trust arbitrary issuers or
          // use this value to select token endpoints. GitHub uses this exact issuer.
          iss: path.endsWith('/github') ? z.literal('https://github.com/login/oauth').optional() : z.never().optional(),
          // Google may echo these metadata fields. They never affect grants.
          scope: z.string().max(16384).optional(), authuser: z.string().max(10).optional(),
          prompt: z.string().max(100).optional(), hd: z.string().max(253).optional(),
        }).refine(value => Boolean(value.code) !== Boolean(value.error)), Object.fromEntries(url.searchParams));
        const completed = await oauth.complete(path.split('/')[4]!, input);
        const redirect = new URL(completed.outcome === 'choose_installation' ? '/app/apps/github' : '/app/connections', config.WEB_ORIGIN);
        redirect.searchParams.set('oauth', completed.outcome);
        res.statusCode = 303;
        res.setHeader('Location', redirect.toString());
        res.end(); return;
      }
      if (req.method === 'GET' && path === '/health/live') { send(res, 200, { data: { status: 'ok' } }); return; }
      if (req.method === 'GET' && path === '/health/ready') {
        await deps.db.query('SELECT 1');
        await deps.redis.ping();
        const migration = await deps.db.query("SELECT name FROM schema_migrations WHERE name=ANY($1::text[])", [['202612050001_foundation', '202612050002_tool_search', '202612050003_billing', '202612070004_github_identity', '202612070005_mcp_oauth']]);
        if (migration.rowCount !== 5) throw new AppError('UNAVAILABLE', 'Service not ready.', 503);
        send(res, 200, { data: { status: 'ready' } }); return;
      }
      if (config.APP_MODE === 'auth-test' && (path === '/mcp' || path.startsWith('/v1/oauth/') || path === '/v1/webhooks/razorpay')) throw new AppError('UNAVAILABLE', 'Only dashboard authentication is enabled in this test profile. Configure live-test for external connections, MCP and payments.', 503);
      if (path === '/mcp') {
        try { await gateway(req, res, req.method === 'POST' ? await readBody(req) : undefined); }
        catch (error) {
          if (error instanceof AppError && error.status === 401) res.setHeader('WWW-Authenticate', config.MCP_OAUTH_ENABLED ? `Bearer resource_metadata="${config.API_ORIGIN}/.well-known/oauth-protected-resource/mcp", scope="${mcpScope}"` : 'Bearer realm="mcp", error="invalid_token"');
          if (config.MCP_OAUTH_ENABLED && error instanceof AppError && error.code === 'PERMISSION_REQUIRED') res.setHeader('WWW-Authenticate', `Bearer error="insufficient_scope", resource_metadata="${config.API_ORIGIN}/.well-known/oauth-protected-resource/mcp", scope="${mcpScope}"`);
          throw error;
        }
        return;
      }
      if (req.method === 'GET' && ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'].includes(path) && config.MCP_OAUTH_ENABLED) {
        send(res, 200, { resource: config.CLERK_MCP_RESOURCE_URL, authorization_servers: [config.CLERK_ISSUER], scopes_supported: [mcpScope], bearer_methods_supported: ['header'], resource_name: config.APP_NAME }); return;
      }
      if (req.method === 'GET' && path === '/.well-known/oauth-authorization-server' && config.MCP_OAUTH_ENABLED) { send(res, 200, await issuerDiscovery()); return; }
      if (path.startsWith('/.well-known/')) throw new AppError('UNAVAILABLE', 'OAuth authorization-server/resource verification is pending. Use a scoped MCP key in local mode.', 503);
      if (req.method === 'POST' && path === '/v1/local/sign-in') {
        if (origin !== config.WEB_ORIGIN) throw new AppError('FORBIDDEN', 'Dashboard origin required.', 403);
        const counter = await deps.redis.eval("local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],60) end; return n", 1, `auth:local:${req.socket.remoteAddress ?? 'unknown'}`);
        if (Number(counter) > 30) throw new AppError('RATE_LIMITED', 'Too many sign-in attempts. Retry in one minute.', 429);
        const input = parseInput(demoSignInSchema, await readBody(req));
        send(res, 200, { data: await identity.demoSignIn(input.identity) }); return;
      }
      if (req.method && !['GET', 'HEAD'].includes(req.method) && origin !== config.WEB_ORIGIN) throw new AppError('FORBIDDEN', 'Dashboard origin required for mutations.', 403);
      const token = bearer(req.headers.authorization);
      const principal = await identity.authenticate(token);
      await reconcileOwnerLimits(deps.db, principal);
      await enforceDashboardRate(deps.redis, principal, req.method ?? '', path);
      if (config.APP_MODE === 'auth-test' && req.method !== 'GET' && /\/(?:connections|auth-configs|mcp-keys|tool-policy|billing)(?:\/|$)/.test(path)) throw new AppError('UNAVAILABLE', 'External credentials, MCP keys and payments are disabled during authentication testing. Configure the reviewed live-test environment first.', 503);
      const body = req.method === 'GET' || req.method === 'HEAD' ? {} : await readBody(req);
      if (config.DEVELOPMENT_ACCESS === 'github-read-only') {
        if (path.includes('/auth-configs/') && req.method !== 'GET') throw new AppError('UNAVAILABLE', 'Custom provider credentials are disabled in this deployment.', 503);
        if (path.includes('/billing') && req.method !== 'GET') throw new AppError('UNAVAILABLE', 'Payments are disabled in this development deployment.', 503);
        if (path.includes('/mcp-keys') && req.method === 'POST' && body && typeof body === 'object' && (body as { allowWrite?: unknown }).allowWrite) throw new AppError('FORBIDDEN', 'Development keys must be read-only.', 403);
      }
      let result: unknown;
      if (req.method === 'GET' && path === '/v1/mcp-grants') result = await mcpOAuth.list(principal);
      else if (req.method === 'DELETE' && /^\/v1\/mcp-grants\/[^/]+$/.test(path)) {
        parseInput(z.strictObject({ confirmation: z.literal('REVOKE OAUTH CLIENT') }), body);
        result = await mcpOAuth.revoke(principal, parseInput(idSchema, path.split('/')[3]));
      }
      else if (req.method === 'GET' && path === '/v1/connection-view') {
        const input = parseInput(z.strictObject({ toolkit: z.enum(['github', 'notion', 'linear', 'slack', 'calendar', 'sheets', 'gmail', 'hubspot']).optional() }), Object.fromEntries(url.searchParams));
        const me = await workspaces.me(principal);
        await ownedProject(deps.db, principal, me.default_project_id);
        const [accounts, detail, policy, installations] = await Promise.all([
          deps.db.query("SELECT id,project_id,toolkit_slug,label,status,scopes,expires_at,last_used_at,source FROM connected_accounts WHERE workspace_id=$1 AND project_id=$2 AND owner_user_id=$3 AND source=$4 ORDER BY (status IN ('active','needs_reauth','error')) DESC,created_at DESC,id LIMIT 100", [principal.workspaceId, me.default_project_id, principal.userId, runtime.source]),
          input.toolkit ? registry.detail(input.toolkit) : null,
          input.toolkit ? policies.get(principal, me.default_project_id) : null,
          input.toolkit === 'github' ? oauth.installationChoices(principal, me.default_project_id) : { items: [], pending: false },
        ]);
        result = { me, accounts: accounts.rows, detail, policy, installations };
      }
      else if (req.method === 'GET' && path === '/v1/me') result = await workspaces.me(principal);
      else if (req.method === 'GET' && path === '/v1/workspace') {
        const me = await workspaces.me(principal);
        result = { id: me.workspace_id, name: me.workspace_name };
      } else if (req.method === 'PATCH' && path === '/v1/workspace') result = await workspaces.renameWorkspace(principal, parseInput(workspaceUpdateSchema, body).name);
      else if (req.method === 'DELETE' && path === '/v1/workspace') {
        parseInput(confirmationSchema, body);
        if (config.APP_MODE !== 'local') throw new AppError('UNAVAILABLE', 'Live workspace deletion is disabled until provider revocation, billing and retention handling are verified. Revoke individual keys/connections or contact the operator.', 503);
        result = await workspaces.requestDeletion(principal);
      }
      else if (req.method === 'POST' && path === '/v1/local/sign-out') result = await identity.logout(token);
      else if (req.method === 'GET' && path === '/v1/projects') result = { items: await workspaces.projects(principal), nextCursor: null };
      else if (req.method === 'POST' && path === '/v1/projects') result = await workspaces.createProject(principal, parseInput(projectCreateSchema, body).name);
      else if (/^\/v1\/projects\/[^/]+\/local\/(github|notion|linear|slack|calendar|sheets|gmail|hubspot)-fixture$/.test(path) && req.method === 'POST') {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        result = await connections.connectFixture(principal, projectId, parseInput(z.strictObject({ label: nameSchema }), body).label, path.endsWith('notion-fixture') ? 'notion' : path.endsWith('linear-fixture') ? 'linear' : path.endsWith('slack-fixture') ? 'slack' : path.endsWith('calendar-fixture') ? 'calendar' : path.endsWith('sheets-fixture') ? 'sheets' : path.endsWith('gmail-fixture') ? 'gmail' : path.endsWith('hubspot-fixture') ? 'hubspot' : 'github');
      } else if (/^\/v1\/projects\/[^/]+\/connections\/(github|notion|linear|slack|calendar|sheets|gmail|hubspot)\/oauth\/start$/.test(path) && req.method === 'POST') {
        const input = parseInput(z.strictObject({ installationId: z.number().int().min(0).max(2147483647).default(0) }), body);
        result = await oauth.start(principal, parseInput(idSchema, path.split('/')[3]), path.split('/')[5]!, input.installationId);
      } else if (/^\/v1\/projects\/[^/]+\/connections\/github\/installation$/.test(path) && req.method === 'POST') {
        const input = parseInput(z.strictObject({ installationId: z.number().int().positive().max(2147483647) }), body);
        result = await oauth.selectInstallation(principal, parseInput(idSchema, path.split('/')[3]), input.installationId);
      } else if (/^\/v1\/projects\/[^/]+\/connections\/[^/]+\/check$/.test(path) && req.method === 'POST') {
        parseInput(z.strictObject({}), body);
        result = await connections.checkGithub(principal, parseInput(idSchema, path.split('/')[3]), parseInput(idSchema, path.split('/')[5]));
      } else if (/^\/v1\/projects\/[^/]+\/connections\/[^/]+\/reconnect$/.test(path) && req.method === 'POST') {
        const input = parseInput(z.strictObject({ confirmation: z.enum(['RECONNECT FIXTURE', 'RECONNECT OAUTH']) }), body);
        const projectId = parseInput(idSchema, path.split('/')[3]);
        const accountId = parseInput(idSchema, path.split('/')[5]);
        result = input.confirmation === 'RECONNECT FIXTURE' ? await connections.reconnectFixture(principal, projectId, accountId) : await oauth.reconnect(principal, projectId, accountId);
      } else if (/^\/v1\/projects\/[^/]+\/connections\/[^/]+$/.test(path) && req.method === 'DELETE') {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        parseInput(z.strictObject({ confirmation: z.literal('DISCONNECT') }), body);
        result = await connections.disconnect(principal, projectId, parseInput(idSchema, path.split('/')[5]));
      } else if (/^\/v1\/projects\/[^/]+\/defaults\/(github|notion|linear|slack|calendar|sheets|gmail|hubspot)$/.test(path) && req.method === 'PUT') {
        result = await connections.setDefault(principal, parseInput(idSchema, path.split('/')[3]), parseInput(z.strictObject({ accountId: idSchema }), body).accountId, path.split('/')[5]);
      } else if (/^\/v1\/projects\/[^/]+\/tool-policy$/.test(path)) {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        if (req.method === 'GET') result = await policies.get(principal, projectId);
        else if (req.method === 'PUT') result = await policies.update(principal, projectId, body);
        else throw new AppError('NOT_FOUND', 'Route unavailable.', 404);
      } else if (/^\/v1\/projects\/[^/]+\/auth-configs$/.test(path)) {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        if (req.method === 'GET') result = await authConfigs.list(principal, projectId);
        else if (req.method === 'POST') {
          const { confirmation: _confirmation, ...input } = parseInput(authConfigCreateSchema, body);
          result = await authConfigs.create(principal, projectId, input);
        } else throw new AppError('NOT_FOUND', 'Route unavailable.', 404);
      } else if (/^\/v1\/projects\/[^/]+\/auth-configs\/[^/]+\/disable$/.test(path) && req.method === 'POST') {
        parseInput(authConfigDisableSchema, body);
        result = await authConfigs.disable(principal, parseInput(idSchema, path.split('/')[3]), parseInput(idSchema, path.split('/')[5]));
      } else if (/^\/v1\/projects\/[^/]+\/mcp-key-tools$/.test(path) && req.method === 'GET') {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        const tools = await policies.visible({ ...principal, projectId, allowWrite: false });
        result = { items: tools.map(tool => ({ slug: tool.slug, title: tool.title, toolkit: tool.toolkit, risk: tool.risk })) };
      } else if (/^\/v1\/projects\/[^/]+\/mcp-keys$/.test(path)) {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        if (req.method === 'GET') result = await keys.list(principal, projectId);
        else if (req.method === 'POST') result = await keys.create(principal, projectId, parseInput(keyCreateSchema, body));
        else throw new AppError('NOT_FOUND', 'Route unavailable.', 404);
      } else if (/^\/v1\/projects\/[^/]+\/mcp-keys\/[^/]+\/rotate$/.test(path) && req.method === 'POST') {
        const { confirmation: _confirmation, ...input } = parseInput(keyRotateRequestSchema, body);
        result = await keys.rotate(principal, parseInput(idSchema, path.split('/')[3]), parseInput(idSchema, path.split('/')[5]), input);
      } else if (/^\/v1\/projects\/[^/]+\/mcp-keys\/[^/]+$/.test(path) && req.method === 'DELETE') {
        parseInput(z.strictObject({ confirmation: z.literal('REVOKE KEY') }), body);
        result = await keys.revoke(principal, parseInput(idSchema, path.split('/')[3]), parseInput(idSchema, path.split('/')[5]));
      }
      else if (/^\/v1\/projects\/[^/]+$/.test(path)) {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        if (req.method === 'PATCH') result = await workspaces.renameProject(principal, projectId, parseInput(projectCreateSchema, body).name);
        else if (req.method === 'DELETE') {
          parseInput(z.strictObject({ confirmation: z.literal('ARCHIVE PROJECT') }), body);
          result = await workspaces.archiveProject(principal, projectId);
        } else throw new AppError('NOT_FOUND', 'Route unavailable.', 404);
      } else if (req.method === 'GET' && path === '/v1/toolkits') {
        if ([...url.searchParams.keys()].some(key => url.searchParams.getAll(key).length !== 1)) throw new AppError('INVALID_INPUT', 'Duplicate filters are not accepted.');
        result = await registry.list(principal, Object.fromEntries(url.searchParams));
      } else if (req.method === 'GET' && /^\/v1\/toolkits\/[a-z]+$/.test(path)) result = await registry.detail(path.split('/')[3]!);
      else if (req.method === 'GET' && /^\/v1\/projects\/[^/]+\/connections$/.test(path)) {
        const projectId = parseInput(idSchema, path.split('/')[3]);
        await ownedProject(deps.db, principal, projectId);
        result = { items: (await deps.db.query("SELECT id,project_id,toolkit_slug,label,status,scopes,expires_at,last_used_at,source FROM connected_accounts WHERE workspace_id=$1 AND project_id=$2 AND source=$3 ORDER BY (status IN ('active','needs_reauth','error')) DESC,created_at DESC,id LIMIT 100", [principal.workspaceId, projectId, runtime.source])).rows, nextCursor: null };
      } else if (req.method === 'GET' && path === '/v1/audit') {
        result = { items: (await deps.db.query("SELECT action,target_type,target_id,timestamp FROM audit_events WHERE workspace_id=$1 AND timestamp>now()-interval '90 days' ORDER BY timestamp DESC,id DESC LIMIT 100", [principal.workspaceId])).rows, nextCursor: null };
      } else if (req.method === 'GET' && path === '/v1/usage') result = await usage(principal, Object.fromEntries(url.searchParams));
      else if (req.method === 'GET' && path === '/v1/billing') {
        const me = await workspaces.me(principal);
        result = { plan: me.plan, limits: me.limits, ...await billing.status(principal) };
      } else if (req.method === 'POST' && path === '/v1/billing/checkout') {
        parseInput(z.strictObject({ confirmation: z.literal('START CHECKOUT') }), body);
        result = await billing.checkout(principal);
      } else if (req.method === 'POST' && path === '/v1/billing/verify') {
        result = await billing.verify(principal, parseInput(z.strictObject({ subscriptionId: idSchema, paymentId: billingPaymentId, signature: z.string().regex(/^[a-f0-9]{64}$/) }), body));
      } else if (req.method === 'POST' && path === '/v1/billing/cancel') {
        const input = parseInput(z.strictObject({ subscriptionId: idSchema, confirmation: z.literal('CANCEL AT PERIOD END') }), body);
        result = await billing.cancel(principal, input.subscriptionId);
      } else if (req.method === 'POST' && path === '/v1/local/billing/simulate') {
        const input = parseInput(z.strictObject({ subscriptionId: idSchema, outcome: z.enum(['captured','failed']), confirmation: z.literal('SIMULATE PAYMENT') }), body);
        result = await billing.simulate(principal, input.subscriptionId, input.outcome);
      } else throw new AppError('NOT_FOUND', 'Route unavailable.', 404);
      send(res, 200, { data: result });
    } catch (error) {
      if (res.headersSent) { res.destroy(); return; }
      const known = error instanceof AppError;
      if (known && error.status === 429) res.setHeader('Retry-After', '60');
      send(res, known ? error.status : 503, { error: { code: known ? error.code : 'UNAVAILABLE', message: known ? error.message : 'Service unavailable. Retry later and refer to the request ID.', requestId } });
    }
  });
  await app.init();
  const server = app.getHttpServer();
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;
  return { app, ...deps, billing,
    get fixture() { return localResource(providers?.fixture); },
    get notionFixture() { return localResource(providers?.notionFixture); },
    get linearFixture() { return localResource(providers?.linearFixture); },
    get slackFixture() { return localResource(providers?.slackFixture); },
    get calendarFixture() { return localResource(providers?.calendarFixture); },
    get sheetsFixture() { return localResource(providers?.sheetsFixture); },
    get gmailFixture() { return localResource(providers?.gmailFixture); },
    get hubspotFixture() { return localResource(providers?.hubspotFixture); },
    get billingFixture() { return localResource(runtime.billingFixture); },
    async close() { await app.close(); await runtime.close(); await deps.close(); } };
}
