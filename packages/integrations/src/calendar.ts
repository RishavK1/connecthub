import { z } from 'zod';
import { defineTool, type AuthorizedProviderContext, type ProviderHttp } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';
const scope = 'https://www.googleapis.com/auth/';
export const calendarPermissions = {
  calendars: `${scope}calendar.calendarlist.readonly`,
  events: `${scope}calendar.events`,
  freebusy: `${scope}calendar.events.freebusy`,
} as const;
export const calendarManifest = {
  slug: 'calendar', version: '1.0.0', apiVersion: 'v3; discovery revision 20261202',
  allowedHosts: ['www.googleapis.com'], auth: 'Google OAuth web client, separate Calendar grant. No Drive/Gmail scopes. Refresh/revoke onboarding is not enabled yet.',
  permissions: Object.values(calendarPermissions),
  docs: [
    'https://developers.google.com/workspace/calendar/api/v3/reference/calendarList/list',
    'https://developers.google.com/workspace/calendar/api/v3/reference/events/list',
    'https://developers.google.com/workspace/calendar/api/v3/reference/events/get',
    'https://developers.google.com/workspace/calendar/api/v3/reference/events/insert',
    'https://developers.google.com/workspace/calendar/api/v3/reference/events/patch',
    'https://developers.google.com/workspace/calendar/api/v3/reference/freebusy/query',
    'https://developers.google.com/workspace/calendar/api/guides/version-resources',
  ],
} as const;
const calendarId = z.string().min(1).max(254).regex(/^[A-Za-z0-9_@.+-]+$/);
const eventId = z.string().min(5).max(1024).regex(/^[A-Za-z0-9_-]+$/);
const instant = z.iso.datetime({ offset: true });
const etag = z.string().min(3).max(256).regex(/^"[\x21\x23-\x7e]{1,254}"$/);
const pagination = { limit: z.number().int().min(1).max(100).default(20), cursor: z.string().min(1).max(1024).regex(/^[A-Za-z0-9_+/=.-]+$/).optional() };
const boundary = z.object({ dateTime: instant.optional(), date: z.iso.date().optional(), timeZone: z.string().max(100).optional() });
const event = z.object({
  id: eventId, etag, status: z.enum(['confirmed', 'tentative', 'cancelled']),
  summary: z.string().max(4096).optional(), description: z.string().max(65536).optional(),
  start: boundary.optional(), end: boundary.optional(), updated: instant.optional(),
});
const calendar = z.object({
  id: calendarId, summary: z.string().max(4096), primary: z.boolean().optional(),
  accessRole: z.enum(['freeBusyReader', 'reader', 'writer', 'owner']), timeZone: z.string().max(100).optional(),
});
function checked<T>(schema: z.ZodType<T>, raw: unknown): T {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) throw new AppError('PROVIDER_ERROR', 'Calendar returned an unsupported response.', 502);
  return parsed.data;
}
function range(start: string, end: string, days: number) {
  const duration = Date.parse(end) - Date.parse(start);
  if (!(duration > 0 && duration <= days * 86_400_000)) throw new AppError('INVALID_INPUT', `Time range must be positive and at most ${days} days.`);
}
const validRange = (start: string, end: string, days: number) => {
  const duration = Date.parse(end) - Date.parse(start);
  return duration > 0 && duration <= days * 86_400_000;
};
function meta(slug: string, title: string, description: string, risk: 'read' | 'write', permission: string, example: Record<string, unknown>) {
  return { slug, toolkit: 'calendar', title, description, risk, requiredPermissions: [permission], example };
}
function page<T>(ctx: AuthorizedProviderContext, schema: z.ZodType<T>, raw: unknown) {
  const value = checked(z.object({ items: z.array(schema).max(100).default([]), nextPageToken: pagination.cursor.optional() }), raw);
  return { requestId: ctx.requestId, data: value.items, ...(value.nextPageToken ? { nextCursor: value.nextPageToken } : {}) };
}
const start = '2026-12-10T10:00:00Z';
const end = '2026-12-10T11:00:00Z';
const sampleEvent = 'abc123def';
const eventsPath = (id: string) => `/calendar/v3/calendars/${encodeURIComponent(id)}/events`;
export const calendarTools = [
  defineTool(meta('calendar_list_calendars', 'List calendars', 'List one bounded page of visible calendars; no discovery of arbitrary users or Drive resources.', 'read', calendarPermissions.calendars, { limit: 20 }),
    z.strictObject(pagination), async (ctx, args) => page(ctx, calendar, (await ctx.http.request({
      method: 'GET', path: `/calendar/v3/users/me/calendarList?${new URLSearchParams({ maxResults: String(args.limit), showDeleted: 'false', ...(args.cursor ? { pageToken: args.cursor } : {}) })}`, safeRead: true,
    })).data)),
  defineTool(meta('calendar_list_events', 'List events', 'List one bounded page in an explicit calendar and positive time window of at most 366 days. Recurrences are expanded by Google; never recursively fetched.', 'read', calendarPermissions.events, { calendarId: 'primary', timeMin: start, timeMax: end, limit: 20 }),
    z.strictObject({ calendarId, timeMin: instant, timeMax: instant, ...pagination }).refine(args => validRange(args.timeMin, args.timeMax, 366), 'Invalid time range.'), async (ctx, args) => {
      range(args.timeMin, args.timeMax, 366);
      return page(ctx, event, (await ctx.http.request({ method: 'GET', path: `${eventsPath(args.calendarId)}?${new URLSearchParams({
        timeMin: args.timeMin, timeMax: args.timeMax, maxResults: String(args.limit), singleEvents: 'true', orderBy: 'startTime', showDeleted: 'false',
        ...(args.cursor ? { pageToken: args.cursor } : {}),
      })}`, safeRead: true })).data);
    }),
  defineTool(meta('calendar_get_event', 'Get event', 'Get one event and its version for a subsequent reviewed update. Attachments, attendee data and conference links are not returned.', 'read', calendarPermissions.events, { calendarId: 'primary', eventId: sampleEvent }),
    z.strictObject({ calendarId, eventId }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(event, (await ctx.http.request({ method: 'GET', path: `${eventsPath(args.calendarId)}/${args.eventId}`, safeRead: true })).data) })),
  defineTool(meta('calendar_get_freebusy', 'Get free/busy', 'Query at most 20 explicit calendars for a positive window of at most 31 days. Provider per-calendar errors are preserved, never presented as availability.', 'read', calendarPermissions.freebusy, { calendarIds: ['primary'], timeMin: start, timeMax: end }),
    z.strictObject({ calendarIds: z.array(calendarId).min(1).max(20), timeMin: instant, timeMax: instant })
      .refine(args => validRange(args.timeMin, args.timeMax, 31) && new Set(args.calendarIds).size === args.calendarIds.length, 'Invalid time range or duplicate calendars.'), async (ctx, args) => {
      range(args.timeMin, args.timeMax, 31);
      if (new Set(args.calendarIds).size !== args.calendarIds.length) throw new AppError('INVALID_INPUT', 'Duplicate calendar identifiers are not accepted.');
      const result = checked(z.object({ calendars: z.record(z.string().max(254), z.object({
        busy: z.array(z.object({ start: instant, end: instant })).max(100).default([]),
        errors: z.array(z.object({ domain: z.string().max(100), reason: z.string().max(100) })).max(20).optional(),
      })) }), (await ctx.http.request({ method: 'POST', path: '/calendar/v3/freeBusy', safeRead: true,
        body: { timeMin: args.timeMin, timeMax: args.timeMax, calendarExpansionMax: 20, items: args.calendarIds.map(id => ({ id })) },
      })).data);
      if (Object.keys(result.calendars).length !== args.calendarIds.length || Object.keys(result.calendars).some(id => !args.calendarIds.includes(id))) throw new AppError('PROVIDER_ERROR', 'Unexpected Calendar availability response.', 502);
      return { requestId: ctx.requestId, data: result.calendars };
    }),
  defineTool(meta('calendar_create_event', 'Create event', 'Create a timed event of at most 31 days in an explicit calendar. No attendees, attachments, recurrence or conference creation. Notifications may still occur; never automatically retried.', 'write', calendarPermissions.events, { calendarId: 'primary', summary: 'Fixture event', start, end }),
    z.strictObject({ calendarId, summary: z.string().min(1).max(256), description: z.string().max(4096).optional(), start: instant, end: instant })
      .refine(args => validRange(args.start, args.end, 31), 'Invalid event duration.'), async (ctx, args) => {
      range(args.start, args.end, 31);
      return { requestId: ctx.requestId, data: checked(event, (await ctx.http.request({ method: 'POST', path: `${eventsPath(args.calendarId)}?sendUpdates=none`, safeRead: false,
        body: { summary: args.summary, ...(args.description !== undefined ? { description: args.description } : {}), start: { dateTime: args.start }, end: { dateTime: args.end } },
      })).data) };
    }),
  defineTool(meta('calendar_update_event', 'Update event', 'Patch only title/description of one event using its required current etag. Stale versions fail; no attendee/time/recurrence changes or automatic retries. Collaborators may be notified.', 'write', calendarPermissions.events, { calendarId: 'primary', eventId: sampleEvent, etag: '"fixture-v1"', summary: 'Reviewed fixture edit' }),
    z.strictObject({ calendarId, eventId, etag, summary: z.string().min(1).max(256).optional(), description: z.string().max(4096).optional() })
      .refine(args => args.summary !== undefined || args.description !== undefined, 'Provide an event change.'), async (ctx, args) => {
      if (args.summary === undefined && args.description === undefined) throw new AppError('INVALID_INPUT', 'Provide a title or description change.');
      return { requestId: ctx.requestId, data: checked(event, (await ctx.http.request({ method: 'PATCH', path: `${eventsPath(args.calendarId)}/${args.eventId}?sendUpdates=none`,
        ifMatch: args.etag, safeRead: false, body: { ...(args.summary !== undefined ? { summary: args.summary } : {}), ...(args.description !== undefined ? { description: args.description } : {}) },
      })).data) };
    }),
];
export async function identifyCalendar(http: ProviderHttp) {
  const value = checked(calendar, (await http.request({ method: 'GET', path: '/calendar/v3/users/me/calendarList/primary', safeRead: true })).data);
  if (!value.primary || value.accessRole !== 'owner') throw new AppError('PERMISSION_REQUIRED', 'An owned primary calendar is required to identify this connection.', 403);
  return { reference: value.id, label: value.summary };
}
