import { z } from 'zod';

export const idSchema = z.uuid();
export const nameSchema = z.string().trim().min(1).max(80);
export const projectCreateSchema = z.strictObject({ name: nameSchema });
export const workspaceUpdateSchema = z.strictObject({ name: nameSchema });
export const confirmationSchema = z.strictObject({ confirmation: z.literal('DELETE WORKSPACE') });
export const demoSignInSchema = z.strictObject({ identity: z.enum(['alice', 'bob']) });
export const keyCreateSchema = z.strictObject({
  label: nameSchema,
  allowWrite: z.boolean().default(false),
  allowedToolIds: z.array(z.string().min(1).max(100)).max(48).optional(),
  expiresInDays: z.number().int().min(1).max(365).default(90),
});
export const keyRotateSchema = z.strictObject({ label: nameSchema.optional(), expiresInDays: z.number().int().min(1).max(365).default(90) });
export const keyRotateRequestSchema = keyRotateSchema.extend({ confirmation: z.literal('ROTATE KEY') });
export const toolkitSchema = z.enum(['github', 'notion', 'linear', 'slack', 'calendar', 'sheets', 'gmail', 'hubspot']);
export const authConfigInputSchema = z.strictObject({
  toolkit: toolkitSchema,
  clientId: z.string().regex(/^[A-Za-z0-9_.-]{1,256}$/),
  clientSecret: z.string().min(8).max(4096),
  scopes: z.array(z.string().min(1).max(100)).max(50).default([]),
});
export const authConfigCreateSchema = authConfigInputSchema.extend({ confirmation: z.literal('STORE OAUTH CLIENT') });
export const authConfigDisableSchema = z.strictObject({ confirmation: z.literal('DISABLE AUTH CONFIG') });
export type Principal = { userId: string; workspaceId: string; subject: string; authenticatedAt: number };
export type ProjectPrincipal = Principal & { projectId: string; keyId?: string; grantId?: string; allowWrite: boolean; allowedToolIds?: string[] | undefined };
export type ErrorCode = 'INVALID_INPUT' | 'UNAUTHENTICATED' | 'FORBIDDEN' | 'NOT_FOUND' | 'CONFLICT' | 'LIMIT_EXCEEDED' | 'QUOTA_EXCEEDED' | 'RATE_LIMITED' | 'UNAVAILABLE' | 'PROVIDER_ERROR' | 'PERMISSION_REQUIRED' | 'RECONNECT_REQUIRED' | 'INTERNAL_ERROR';
export class AppError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  constructor(code: ErrorCode, message: string, status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}
export function parseInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const result = schema.safeParse(input);
  if (!result.success) throw new AppError('INVALID_INPUT', 'Input does not match the documented schema.', 400);
  return result.data;
}
