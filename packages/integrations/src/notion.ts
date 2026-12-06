import { z } from 'zod';
import { defineTool, type AuthorizedProviderContext } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';
export const notionManifest = {
  slug: 'notion', version: '1.0.0', apiVersion: '2026-12-01', allowedHosts: ['api.notion.com'],
  auth: 'Public OAuth or encrypted internal integration token. Capabilities are configured in Notion; pages must be shared with the integration.',
  permissions: ['content:read', 'content:insert'],
  docs: ['https://developers.notion.com/reference/capabilities', 'https://developers.notion.com/reference/post-search', 'https://developers.notion.com/reference/retrieve-a-page', 'https://developers.notion.com/reference/get-block-children', 'https://developers.notion.com/reference/retrieve-a-block', 'https://developers.notion.com/reference/post-page', 'https://developers.notion.com/reference/patch-block-children', 'https://developers.notion.com/reference/get-self'],
} as const;
const id = z.uuid();
const pagination = { limit: z.number().int().min(1).max(100).default(20), cursor: z.uuid().optional() };
const page = z.object({ object: z.literal('page'), id, created_time: z.string().max(40).optional(), last_edited_time: z.string().max(40).optional(), in_trash: z.boolean().optional(), is_archived: z.boolean().optional() });
const text = z.object({ plain_text: z.string().max(4096).optional(), text: z.object({ content: z.string().max(4096) }).optional() });
const block = z.object({
  object: z.literal('block'), id, type: z.string().max(80).optional(), has_children: z.boolean().optional(),
  paragraph: z.object({ rich_text: z.array(text).max(100) }).optional(),
  heading_1: z.object({ rich_text: z.array(text).max(100) }).optional(),
  heading_2: z.object({ rich_text: z.array(text).max(100) }).optional(),
  heading_3: z.object({ rich_text: z.array(text).max(100) }).optional(),
  bulleted_list_item: z.object({ rich_text: z.array(text).max(100) }).optional(),
  numbered_list_item: z.object({ rich_text: z.array(text).max(100) }).optional(),
  code: z.object({ rich_text: z.array(text).max(100), language: z.string().max(80) }).optional(),
});
function checked<T>(schema: z.ZodType<T>, input: unknown): T {
  const result = schema.safeParse(input);
  if (!result.success) throw new AppError('PROVIDER_ERROR', 'Notion returned an unsupported response.', 502);
  return result.data;
}
function meta(slug: string, title: string, description: string, risk: 'read' | 'write', example: Record<string, unknown>) {
  return { slug, toolkit: 'notion', title, description, risk, requiredPermissions: [risk === 'read' ? 'content:read' : 'content:insert'], example };
}
function list<T>(ctx: AuthorizedProviderContext, schema: z.ZodType<T>, input: unknown) {
  const result = checked(z.object({ results: z.array(schema).max(100), has_more: z.boolean(), next_cursor: id.nullable() }), input);
  return { requestId: ctx.requestId, data: result.results, ...(result.has_more && result.next_cursor ? { nextCursor: result.next_cursor } : {}) };
}
const exampleId = '12345678-1234-4234-8234-123456789abc';
export const notionTools = [
  defineTool(meta('notion_search', 'Search pages', 'Search accessible page titles in one bounded page. Shared-page access is required; not a complete workspace inventory.', 'read', { query: 'Roadmap', limit: 20 }),
    z.strictObject({ query: z.string().max(200).default(''), ...pagination }), async (ctx, args) => {
      const response = await ctx.http.request({ method: 'POST', path: '/v1/search', body: { query: args.query, filter: { property: 'object', value: 'page' }, page_size: args.limit, ...(args.cursor ? { start_cursor: args.cursor } : {}) }, safeRead: true });
      return list(ctx, page, response.data);
    }),
  defineTool(meta('notion_get_page', 'Get page', 'Get page metadata only. Use list blocks for page content; large relation/property expansion is not performed.', 'read', { pageId: exampleId }),
    z.strictObject({ pageId: id }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(page, (await ctx.http.request({ method: 'GET', path: `/v1/pages/${args.pageId}`, safeRead: true })).data) })),
  defineTool(meta('notion_list_blocks', 'List blocks', 'List one bounded page of immediate child blocks. Does not recursively fetch children or media URLs.', 'read', { blockId: exampleId, limit: 20 }),
    z.strictObject({ blockId: id, ...pagination }), async (ctx, args) => {
      const query = new URLSearchParams({ page_size: String(args.limit), ...(args.cursor ? { start_cursor: args.cursor } : {}) });
      return list(ctx, block, (await ctx.http.request({ method: 'GET', path: `/v1/blocks/${args.blockId}/children?${query}`, safeRead: true })).data);
    }),
  defineTool(meta('notion_get_block', 'Get block', 'Get one block, projecting textual content and metadata only. Non-text media is not downloaded.', 'read', { blockId: exampleId }),
    z.strictObject({ blockId: id }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(block, (await ctx.http.request({ method: 'GET', path: `/v1/blocks/${args.blockId}`, safeRead: true })).data) })),
  defineTool(meta('notion_create_page', 'Create page', 'Create a titled child of an explicitly selected shared parent page. No database schema, templates or arbitrary properties. May notify collaborators.', 'write', { parentPageId: exampleId, title: 'Fixture child page' }),
    z.strictObject({ parentPageId: id, title: z.string().min(1).max(256) }), async (ctx, args) => ({
      requestId: ctx.requestId, data: checked(page, (await ctx.http.request({ method: 'POST', path: '/v1/pages', safeRead: false, body: { parent: { page_id: args.parentPageId }, properties: { title: { type: 'title', title: [{ type: 'text', text: { content: args.title } }] } } } })).data),
    })),
  defineTool(meta('notion_append_text_blocks', 'Append text blocks', 'Append 1–20 plain-text paragraph blocks to an explicit parent. Each paragraph is at most 2,000 characters; no nesting, URLs or generic block payloads.', 'write', { blockId: exampleId, paragraphs: ['Fixture paragraph.'] }),
    z.strictObject({ blockId: id, paragraphs: z.array(z.string().min(1).max(2000)).min(1).max(20) }), async (ctx, args) => list(ctx, block, (await ctx.http.request({ method: 'PATCH', path: `/v1/blocks/${args.blockId}/children`, safeRead: false, body: { children: args.paragraphs.map(content => ({ object: 'block', type: 'paragraph', paragraph: { rich_text: [{ type: 'text', text: { content } }] } })) } })).data)),
];
export async function identifyNotion(http: AuthorizedProviderContext['http']) {
  const user = checked(z.object({ object: z.literal('user'), id, type: z.literal('bot'), name: z.string().max(80).nullable().optional() }), (await http.request({ method: 'GET', path: '/v1/users/me', safeRead: true })).data);
  return { reference: user.id, label: user.name || null };
}
