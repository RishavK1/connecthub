import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { z } from 'zod';
import { AppError } from '../../../../../packages/contracts/src/index.ts';
import type { ProjectPrincipal } from '../../../../../packages/contracts/src/index.ts';
import type { policyService } from './policy.ts';
import type { invocationService } from '../usage/admission.ts';
import { ownedProject, type Database } from '../../../../../packages/database/src/index.ts';
import { bearer } from '../identity/service.ts';

export function mcpGateway(db: Database, keys: { authenticate(token: string): Promise<ProjectPrincipal> }, policies: ReturnType<typeof policyService>, invocations: ReturnType<typeof invocationService>, developmentOwners: readonly string[] = []) {
  return async (req: IncomingMessage, res: ServerResponse, body: unknown) => {
    const principal = await keys.authenticate(bearer(req.headers.authorization));
    if (developmentOwners.length && !developmentOwners.includes(principal.subject)) throw new AppError('FORBIDDEN', 'This development deployment is restricted to its owner.', 403);
    const project = await ownedProject(db, principal, principal.projectId);
    // Keep tools/list available even when policy exposes no tools.
    const server = new McpServer({ name: 'ConnectHub', version: '0.1.0' }, { capabilities: { tools: {} } });
    const visible = await policies.visible(principal);
    const safe = async (fn: () => Promise<unknown>) => {
      try {
        const value = await fn();
        return { content: [{ type: 'text' as const, text: JSON.stringify(value) }] };
      } catch (error) {
        const code = error instanceof AppError ? error.code : 'UNAVAILABLE';
        const message = error instanceof AppError ? error.message : 'Service unavailable. Retry later.';
        return { isError: true, content: [{ type: 'text' as const, text: JSON.stringify({ error: { code, message } }) }] };
      }
    };
    if (project.mode === 'direct') {
      for (const tool of visible) server.registerTool(tool.slug, {
        description: tool.description, inputSchema: tool.schema,
        annotations: { readOnlyHint: tool.risk === 'read', destructiveHint: false, idempotentHint: tool.risk === 'read', openWorldHint: true },
      }, async args => safe(() => invocations.invoke(principal, tool.slug, args)));
    } else {
      const filtered = async () => policies.visible(await keys.authenticate(bearer(req.headers.authorization)));
      server.registerTool('search_tools', { description: 'Search only tools permitted for this project and key. No provider call or usage charge.', inputSchema: z.strictObject({ query: z.string().min(1).max(200), limit: z.number().int().min(1).max(25).default(10) }) },
        async args => safe(async () => {
           const tools = await policies.search(await keys.authenticate(bearer(req.headers.authorization)), args);
           return { tools: tools.map(tool => ({ name: tool.slug, description: tool.description, risk: tool.risk })) };
        }));
      server.registerTool('get_tool_schema', { description: 'Get the schema of one permitted provider tool.', inputSchema: z.strictObject({ name: z.string().min(1).max(100) }) },
        async args => safe(async () => {
          const tool = (await filtered()).find(tool => tool.slug === args.name);
          if (!tool) throw new AppError('FORBIDDEN', 'Tool unavailable for this credential.', 403);
          return { name: tool.slug, inputSchema: tool.inputSchema, risk: tool.risk };
        }));
      server.registerTool('invoke_tool', { description: 'Invoke one enabled provider tool using the same policy and metering checks as direct mode. Meta-tools cannot be targets.', inputSchema: z.strictObject({ name: z.string().min(1).max(100), args: z.record(z.string().max(100), z.unknown()) }) },
        async args => safe(() => invocations.invoke(principal, args.name, args.args)));
    }
    // Omitted generator means stateless; installed SDK's exact optional type
    // does not accept an explicitly supplied undefined.
    const transport = new StreamableHTTPServerTransport({ enableJsonResponse: true });
    res.once('close', () => { void transport.close(); void server.close(); });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  };
}
