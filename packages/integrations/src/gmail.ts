import { z } from 'zod';
import { defineTool, type ProviderHttp, type AuthorizedProviderContext } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';
export const gmailPermissions = {
  read: 'https://www.googleapis.com/auth/gmail.readonly',
  draft: 'https://www.googleapis.com/auth/gmail.compose',
  send: 'https://www.googleapis.com/auth/gmail.send',
} as const;
export const gmailManifest = {
  slug: 'gmail', version: '1.0.0', apiVersion: 'v1; discovery revision 20261201',
  allowedHosts: ['gmail.googleapis.com'],
  auth: 'Separate Google Gmail OAuth grant. Restricted/sensitive scope verification and possible security assessment are launch gates. Read tools return metadata/snippets, not full bodies. Real auth/refresh/revoke is disabled.',
  permissions: Object.values(gmailPermissions),
  docs: ['https://developers.google.com/workspace/gmail/api/guides/sending',
    ...['messages/list', 'messages/get', 'threads/list', 'threads/get', 'drafts/create', 'messages/send'].map(path => `https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.${path}`)],
} as const;
const id = z.string().min(1).max(64).regex(/^[a-f0-9]+$/);
const address = z.email().max(254).regex(/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/);
const pagination = {
  limit: z.number().int().min(1).max(100).default(20),
  cursor: z.string().min(1).max(1024).regex(/^[A-Za-z0-9_+/=.-]+$/).optional(),
};
const listSchema = z.strictObject({ ...pagination, query: z.string().max(256).regex(/^[^\x00-\x1f\x7f]*$/).default('') });
const messageRef = z.object({ id, threadId: id });
const rawMessage = messageRef.extend({
  snippet: z.string().max(4096).optional(), labelIds: z.array(z.string().max(100)).max(100).optional(),
  internalDate: z.string().regex(/^\d{1,20}$/).optional(),
  payload: z.object({ headers: z.array(z.object({ name: z.string().max(100), value: z.string().max(4096) })).max(1000).default([]) }).optional(),
});
const headerNames = ['from', 'to', 'subject', 'date'];
function projectMessage(raw: unknown) {
  const message = checked(rawMessage, raw);
  return { id: message.id, threadId: message.threadId, ...(message.snippet !== undefined ? { snippet: message.snippet } : {}),
    ...(message.labelIds ? { labelIds: message.labelIds } : {}), ...(message.internalDate ? { internalDate: message.internalDate } : {}),
    headers: message.payload?.headers.filter(header => headerNames.includes(header.name.toLowerCase())).slice(0, 20) ?? [] };
}
function checked<T>(schema: z.ZodType<T>, raw: unknown): T {
  const value = schema.safeParse(raw);
  if (!value.success) throw new AppError('PROVIDER_ERROR', 'Gmail returned an unsupported or oversized response.', 502);
  return value.data;
}
const mailInput = z.strictObject({
  to: z.array(address).min(1).max(10), subject: z.string().min(1).max(256).regex(/^[^\x00-\x1f\x7f]*$/),
  text: z.string().min(1).max(16384),
}).refine(args => new Set(args.to.map(value => value.toLowerCase())).size === args.to.length, 'Duplicate recipients are not accepted.');
function rawEmail(ctx: AuthorizedProviderContext, args: z.infer<typeof mailInput>) {
  const sender = address.safeParse(ctx.senderEmail);
  if (!sender.success) throw new AppError('RECONNECT_REQUIRED', 'Verified Gmail sender identity is missing. Reconnect.', 403);
  // Encode each Unicode subject chunk separately so encoded words never split
  // a UTF-8 character or exceed RFC2047's 75-character encoded-word limit.
  const words: string[] = [];
  let chunk = '';
  for (const char of args.subject) {
    if (Buffer.byteLength(chunk + char) > 42) { words.push(`=?UTF-8?B?${Buffer.from(chunk).toString('base64')}?=`); chunk = ''; }
    chunk += char;
  }
  if (chunk) words.push(`=?UTF-8?B?${Buffer.from(chunk).toString('base64')}?=`);
  const to = args.to.map((value, index) => index === 0 ? value : `,\r\n ${value}`).join('');
  const body = Buffer.from(args.text.replace(/\r\n|\r|\n/g, '\r\n'), 'utf8').toString('base64').match(/.{1,76}/g)!.join('\r\n');
  const mime = `From: ${sender.data}\r\nTo: ${to}\r\nSubject: ${words.join('\r\n ')}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${body}\r\n`;
  return Buffer.from(mime).toString('base64url');
}
function meta(slug: string, title: string, description: string, risk: 'read' | 'write', permission: string, example: Record<string, unknown>) {
  return { slug, toolkit: 'gmail', title, description, risk, requiredPermissions: [permission], example };
}
const root = '/gmail/v1/users/me';
const metadataQuery = new URLSearchParams({ format: 'metadata' });
for (const name of ['From', 'To', 'Subject', 'Date']) metadataQuery.append('metadataHeaders', name);
const mailExample = { to: ['recipient@example.test'], subject: 'Fixture only', text: 'This is a local HTTP fixture, not real mail.' };
export const gmailTools = [
  defineTool(meta('gmail_list_messages', 'List messages', 'List one bounded page of message IDs in the selected mailbox. Gmail search query is bounded; spam/trash excluded. No full message bodies or attachments.', 'read', gmailPermissions.read, { limit: 20 }),
    listSchema, async (ctx, args) => {
      const query = new URLSearchParams({ maxResults: String(args.limit), q: args.query, includeSpamTrash: 'false', ...(args.cursor ? { pageToken: args.cursor } : {}) });
      const result = checked(z.object({ messages: z.array(messageRef).max(100).default([]), nextPageToken: pagination.cursor.optional() }), (await ctx.http.request({ method: 'GET', path: `${root}/messages?${query}`, safeRead: true })).data);
      return { requestId: ctx.requestId, data: result.messages, ...(result.nextPageToken ? { nextCursor: result.nextPageToken } : {}) };
    }),
  defineTool(meta('gmail_get_message', 'Get message', 'Read one message metadata/snippet only: selected headers, labels and timestamp. Full bodies, raw MIME and attachments are not fetched or returned.', 'read', gmailPermissions.read, { messageId: 'abc123' }),
    z.strictObject({ messageId: id }), async (ctx, args) => {
      const message = projectMessage((await ctx.http.request({ method: 'GET', path: `${root}/messages/${args.messageId}?${metadataQuery}`, safeRead: true })).data);
      if (message.id !== args.messageId) throw new AppError('PROVIDER_ERROR', 'Gmail returned an unexpected message.', 502);
      return { requestId: ctx.requestId, data: message };
    }),
  defineTool(meta('gmail_list_threads', 'List threads', 'List one bounded page of thread IDs/snippets. No recursive message fetching; spam/trash excluded.', 'read', gmailPermissions.read, { limit: 20 }),
    listSchema, async (ctx, args) => {
      const query = new URLSearchParams({ maxResults: String(args.limit), q: args.query, includeSpamTrash: 'false', ...(args.cursor ? { pageToken: args.cursor } : {}) });
      const result = checked(z.object({ threads: z.array(z.object({ id, snippet: z.string().max(4096).optional() })).max(100).default([]), nextPageToken: pagination.cursor.optional() }), (await ctx.http.request({ method: 'GET', path: `${root}/threads?${query}`, safeRead: true })).data);
      return { requestId: ctx.requestId, data: result.threads, ...(result.nextPageToken ? { nextCursor: result.nextPageToken } : {}) };
    }),
  defineTool(meta('gmail_get_thread', 'Get thread', 'Get metadata/snippets for at most 100 messages in one thread. Larger threads fail with a bounded response error; full bodies/attachments are not returned.', 'read', gmailPermissions.read, { threadId: 'def456' }),
    z.strictObject({ threadId: id }), async (ctx, args) => {
      const result = checked(z.object({ id, messages: z.array(rawMessage).max(100).default([]) }), (await ctx.http.request({ method: 'GET', path: `${root}/threads/${args.threadId}?${metadataQuery}`, safeRead: true })).data);
      if (result.id !== args.threadId) throw new AppError('PROVIDER_ERROR', 'Gmail returned an unexpected thread.', 502);
      return { requestId: ctx.requestId, data: { id: result.id, messages: result.messages.map(projectMessage) } };
    }),
  defineTool(meta('gmail_create_draft', 'Create draft', 'Create a plain-text draft for 1–10 explicit recipients. Does not send. Sender comes from the verified account; no HTML, attachments, custom headers, CC/BCC or automatic retry.', 'write', gmailPermissions.draft, mailExample),
    mailInput, async (ctx, args) => ({ requestId: ctx.requestId, data: checked(z.object({ id: z.string().min(1).max(200), message: messageRef }), (await ctx.http.request({ method: 'POST', path: `${root}/drafts`, body: { message: { raw: rawEmail(ctx, args) } }, safeRead: false })).data) })),
  defineTool(meta('gmail_send_message', 'Send message', 'Send plain-text mail to 1–10 explicit recipients from the verified account. Irreversible external delivery; separate write opt-in required. No custom headers, attachments or automatic retry; unknown outcomes must not be blindly retried.', 'write', gmailPermissions.send, mailExample),
    mailInput, async (ctx, args) => ({ requestId: ctx.requestId, data: checked(messageRef, (await ctx.http.request({ method: 'POST', path: `${root}/messages/send`, body: { raw: rawEmail(ctx, args) }, safeRead: false })).data) })),
];
export async function identifyGmail(http: ProviderHttp) {
  const profile = checked(z.object({ emailAddress: address }), (await http.request({ method: 'GET', path: `${root}/profile`, safeRead: true })).data);
  return { reference: profile.emailAddress.toLowerCase(), label: profile.emailAddress, senderEmail: profile.emailAddress };
}
