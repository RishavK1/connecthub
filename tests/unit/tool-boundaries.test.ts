import { test } from 'node:test';
import assert from 'node:assert/strict';
import { implementedTools } from '../../packages/integrations/src/registry.ts';
import type { AuthorizedProviderContext } from '../../packages/integration-core/src/index.ts';

// These are parameterized negative contract cases, not a claim that all security
// acceptance requirements are covered. Every assertion also checks zero I/O.
for (const tool of implementedTools) {
  async function rejected(input: unknown, code = 'INVALID_INPUT', permissions = [...tool.requiredPermissions]) {
    let outbound = 0;
    const ctx: AuthorizedProviderContext = {
      requestId: 'boundary-test', installationId: 1, permissions,
      http: { async request() { outbound++; throw new Error('Unexpected provider request'); } },
    };
    await assert.rejects(() => tool.execute(ctx, input), { code });
    assert.equal(outbound, 0);
  }
  for (const [shape, input] of [['null', null], ['array', []], ['string', ''], ['number', 1], ['boolean', true]] as const) {
    test(`${tool.slug} rejects ${shape} root before provider I/O`, () => rejected(input));
  }
  for (const key of ['url', 'workspaceId', 'userId', 'Authorization']) {
    test(`${tool.slug} rejects caller-controlled ${key}`, () => rejected({ ...tool.example, [key]: 'untrusted' }));
  }
  test(`${tool.slug} denies absent provider permissions before I/O`, () => rejected(tool.example, 'PERMISSION_REQUIRED', []));
  const properties = tool.inputSchema.properties as Record<string, { type?: string; maxLength?: number; maximum?: number; maxItems?: number }>;
  for (const [field, schema] of Object.entries(properties)) {
    test(`${tool.slug}.${field} rejects wrong type without coercion`, () => rejected({ ...tool.example, [field]: schema.type === 'string' ? 123 : schema.type === 'array' ? {} : '123' }));
    if (schema.maxLength !== undefined) {
      test(`${tool.slug}.${field} rejects oversized string`, () => rejected({ ...tool.example, [field]: 'x'.repeat(schema.maxLength! + 1) }));
    }
    if (schema.maximum !== undefined) {
      test(`${tool.slug}.${field} rejects number above cap`, () => rejected({ ...tool.example, [field]: schema.maximum! + 1 }));
    }
    if (schema.maxItems !== undefined) {
      test(`${tool.slug}.${field} rejects array above cap`, () => rejected({ ...tool.example, [field]: Array(schema.maxItems! + 1).fill('text') }));
    }
  }
}
