import { z } from 'zod';
import { defineTool, type AuthorizedProviderContext, type ProviderHttp } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';
export const slackManifest = {
  slug: 'slack', version: '1.0.0', apiVersion: 'Web API reviewed 2026-12-05',
  auth: 'OAuth v2 workspace bot installation. Public channels only; no DMs, auto-join, impersonation or chat:write.public. Bot membership and distribution approval still apply.',
  allowedHosts: ['slack.com'], permissions: ['channels:read', 'channels:history', 'chat:write'],
  docs: ['https://docs.slack.dev/reference/methods/conversations.list', 'https://docs.slack.dev/reference/methods/conversations.info', 'https://docs.slack.dev/reference/methods/conversations.history', 'https://docs.slack.dev/reference/methods/conversations.replies', 'https://docs.slack.dev/reference/methods/chat.postMessage', 'https://docs.slack.dev/reference/methods/auth.test'],
} as const;
const channelId = z.string().regex(/^C[A-Z0-9]{8,20}$/);
const timestamp = z.string().regex(/^\d{10,13}\.\d{6}$/);
const cursor = z.string().min(1).max(1024).regex(/^[A-Za-z0-9_+/=.-]+$/);
const pagination = { limit: z.number().int().min(1).max(15).default(15), cursor: cursor.optional() };
const channel = z.object({ id: channelId, name: z.string().max(80), is_private: z.literal(false), is_archived: z.boolean().optional(), is_member: z.boolean().optional() });
const message = z.object({ ts: timestamp, text: z.string().max(40000).optional(), user: z.string().max(40).optional(), thread_ts: timestamp.optional() });
function checked<T>(schema: z.ZodType<T>, raw: unknown): T {
  const value = schema.safeParse(raw);
  if (!value.success) throw new AppError('PROVIDER_ERROR', 'Slack returned an unsupported response.', 502);
  return value.data;
}
export async function slackRequest(http: ProviderHttp, method: 'conversations.list' | 'conversations.info' | 'conversations.history' | 'conversations.replies' | 'chat.postMessage' | 'auth.test', input: Record<string, string | number | boolean>) {
  const write = method === 'chat.postMessage';
  const post = write || method === 'auth.test';
  const response = await http.request({
    method: post ? 'POST' : 'GET',
    path: `/api/${method}${post ? '' : `?${new URLSearchParams(Object.entries(input).map(([key, value]) => [key, String(value)]))}`}`,
    ...(post ? { body: input } : {}), safeRead: !write,
  });
  const envelope = checked(z.object({ ok: z.boolean(), error: z.string().max(100).optional() }).passthrough(), response.data);
  if (!envelope.ok) {
    if (['invalid_auth', 'token_expired', 'token_revoked', 'account_inactive'].includes(envelope.error ?? '')) throw new AppError('RECONNECT_REQUIRED', 'Slack authorization expired or revoked. Reconnect.', 403);
    if (['missing_scope', 'not_in_channel', 'no_permission', 'not_allowed_token_type', 'channel_not_found'].includes(envelope.error ?? '')) throw new AppError('PERMISSION_REQUIRED', 'Slack requires the correct bot scopes, supported channel and bot membership. No automatic channel join is attempted.', 403);
    if (envelope.error === 'ratelimited') throw new AppError('RATE_LIMITED', 'Slack rate limit reached. Retry later; writes are not automatically replayed.', 429);
    throw new AppError('PROVIDER_ERROR', 'Slack operation failed. Do not blindly retry a message with an unknown outcome.', 502);
  }
  return envelope;
}
function meta(slug: string, title: string, description: string, risk: 'read' | 'write', permissions: string[], example: Record<string, unknown>) { return { slug, toolkit: 'slack', title, description, risk, requiredPermissions: permissions, example }; }
function messages(ctx: AuthorizedProviderContext, raw: unknown) {
  const value = checked(z.object({ messages: z.array(message).max(15), response_metadata: z.object({ next_cursor: cursor.or(z.literal('')).optional() }).optional(), has_more: z.boolean().optional() }), raw);
  return { requestId: ctx.requestId, data: value.messages, ...(value.response_metadata?.next_cursor ? { nextCursor: value.response_metadata.next_cursor } : {}), ...(value.has_more && !value.response_metadata?.next_cursor ? { truncated: true } : {}) };
}
const sample = 'C012AB3CD';
export const slackTools = [
  defineTool(meta('slack_list_channels', 'List channels', 'List one bounded page of public, non-archived channels visible to the bot. No private conversations or DMs.', 'read', ['channels:read'], { limit: 15 }), z.strictObject(pagination), async (ctx, args) => {
    const value = checked(z.object({ channels: z.array(channel).max(15), response_metadata: z.object({ next_cursor: cursor.or(z.literal('')).optional() }).optional() }),
      await slackRequest(ctx.http, 'conversations.list', { limit: args.limit, types: 'public_channel', exclude_archived: true, ...(args.cursor ? { cursor: args.cursor } : {}) }));
    return { requestId: ctx.requestId, data: value.channels, ...(value.response_metadata?.next_cursor ? { nextCursor: value.response_metadata.next_cursor } : {}) };
  }),
  defineTool(meta('slack_get_channel', 'Get channel', 'Get public-channel metadata. Provider scope/membership restrictions are enforced.', 'read', ['channels:read'], { channelId: sample }), z.strictObject({ channelId }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(z.object({ channel }), await slackRequest(ctx.http, 'conversations.info', { channel: args.channelId })).channel })),
  defineTool(meta('slack_get_channel_history', 'Get channel history', 'Read at most 15 messages from a public channel the bot can access. Commercial distribution may impose a one-request-per-minute provider limit.', 'read', ['channels:history'], { channelId: sample, limit: 15 }), z.strictObject({ channelId, ...pagination }), async (ctx, args) => messages(ctx, await slackRequest(ctx.http, 'conversations.history', { channel: args.channelId, limit: args.limit, ...(args.cursor ? { cursor: args.cursor } : {}) }))),
  defineTool(meta('slack_get_thread', 'Get thread', 'Read a bounded thread when the selected bot token and channel permit it. Unsupported token types return permission-required; no user-token escalation.', 'read', ['channels:history'], { channelId: sample, threadTs: '1482960137.003543', limit: 15 }), z.strictObject({ channelId, threadTs: timestamp, ...pagination }), async (ctx, args) => messages(ctx, await slackRequest(ctx.http, 'conversations.replies', { channel: args.channelId, ts: args.threadTs, limit: args.limit, ...(args.cursor ? { cursor: args.cursor } : {}) }))),
  defineTool(meta('slack_send_message', 'Send message', 'Send up to 4,000 plain-text characters as the installed bot in an explicit public channel. May notify members. No attachments, arbitrary markup, impersonation or automatic retry.', 'write', ['chat:write'], { channelId: sample, text: 'Local fixture message.' }), z.strictObject({ channelId, text: z.string().min(1).max(4000) }), async (ctx, args) => {
    const value = checked(z.object({ channel: channelId, ts: timestamp }), await slackRequest(ctx.http, 'chat.postMessage', { channel: args.channelId, text: args.text, mrkdwn: false, parse: 'none', unfurl_links: false, unfurl_media: false }));
    return { requestId: ctx.requestId, data: value };
  }),
  defineTool(meta('slack_reply_thread', 'Reply to thread', 'Post one plain-text bot reply to an explicit parent timestamp. Does not broadcast to the channel. May notify thread participants; never automatically retried.', 'write', ['chat:write'], { channelId: sample, threadTs: '1482960137.003543', text: 'Local fixture reply.' }), z.strictObject({ channelId, threadTs: timestamp, text: z.string().min(1).max(4000) }), async (ctx, args) => {
    const value = checked(z.object({ channel: channelId, ts: timestamp }), await slackRequest(ctx.http, 'chat.postMessage', { channel: args.channelId, thread_ts: args.threadTs, text: args.text, mrkdwn: false, parse: 'none', unfurl_links: false, unfurl_media: false, reply_broadcast: false }));
    return { requestId: ctx.requestId, data: value };
  }),
];
export async function identifySlack(http: ProviderHttp) {
  const value = checked(z.object({ team_id: z.string().regex(/^T[A-Z0-9]{8,20}$/), user_id: z.string().max(40), bot_id: z.string().min(1).max(40), team: z.string().min(1).max(80) }), await slackRequest(http, 'auth.test', {}));
  return { reference: `${value.team_id}:${value.bot_id}`, label: value.team };
}
