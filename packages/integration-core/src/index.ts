import { z } from 'zod';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { AppError } from '../../contracts/src/index.ts';

export type Risk = 'read' | 'write';
export type ProviderRequest = { method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'; path: string; body?: unknown; form?: Record<string, string>; safeRead: boolean; ifMatch?: string };
export interface ProviderHttp {
  request(input: ProviderRequest): Promise<{ data: unknown; headers: Record<string, string | undefined> }>;
}
export type AuthorizedProviderContext = { http: ProviderHttp; requestId: string; permissions: string[]; installationId: number; senderEmail?: string };
export type NormalizedResult = { data: unknown; requestId: string; nextCursor?: string; truncated?: boolean };
export type ToolDefinition = {
  slug: string; toolkit: string; title: string; description: string; version: string;
  risk: Risk; requiredPermissions: string[]; schema: z.ZodObject; inputSchema: Record<string, unknown>; example: Record<string, unknown>;
  execute(context: AuthorizedProviderContext, input: unknown): Promise<NormalizedResult>;
};
const ajv = new Ajv2020({ strict: true, allErrors: false, coerceTypes: false, useDefaults: false, removeAdditional: false, validateFormats: false });
export function defineTool<S extends z.ZodObject>(
  metadata: { slug: string; toolkit: string; title: string; description: string; risk: Risk; requiredPermissions: string[]; example: Record<string, unknown> },
  schema: S,
  execute: (context: AuthorizedProviderContext, input: z.infer<S>) => Promise<NormalizedResult>,
): ToolDefinition {
  const inputSchema = z.toJSONSchema(schema, { target: 'draft-2020-12', io: 'input' }) as Record<string, unknown>;
  const validate = ajv.compile(inputSchema);
  return {
    ...metadata, version: '1.0.0', schema, inputSchema,
    async execute(context, input) {
      if (!validate(input)) throw new AppError('INVALID_INPUT', 'Tool arguments do not match the input schema.');
      const parsed = schema.safeParse(input);
      if (!parsed.success) throw new AppError('INVALID_INPUT', 'Tool arguments do not match the input schema.');
      if (metadata.requiredPermissions.some(permission => !context.permissions.includes(permission))) throw new AppError('PERMISSION_REQUIRED', 'Provider permissions are missing. Reconnect with the required permissions.', 403);
      return execute(context, parsed.data);
    },
  };
}
