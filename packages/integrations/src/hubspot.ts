import { z } from 'zod';
import { defineTool, type ProviderHttp } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';
export const hubspotPermissions = ['crm.objects.contacts.read', 'crm.objects.companies.read', 'crm.objects.contacts.write'] as const;
export const hubspotManifest = {
  slug: 'hubspot', version: '1.0.0', apiVersion: 'CRM v3; OAuth introspection 2026-09',
  allowedHosts: ['api.hubapi.com'], auth: 'HubSpot public OAuth app. CRM test account only for verification. Introspection uses the separately bounded official OAuth host, credentials in form body, never a token in the URL. Real OAuth/refresh/revoke wiring pending.',
  permissions: hubspotPermissions,
  docs: ['https://developers.hubspot.com/docs/guides/api/crm/objects/contacts',
    'https://developers.hubspot.com/docs/guides/api/crm/objects/companies',
    'https://developers.hubspot.com/docs/api-reference/latest/authentication/manage-oauth-tokens',
    'https://developers.hubspot.com/docs/api-reference/legacy/authentication/oauth-tokens/v1/migration-guide'],
} as const;
const id = z.string().min(1).max(30).regex(/^[1-9]\d*$/);
const pageArgs = { limit: z.number().int().min(1).max(100).default(20), cursor: z.string().min(1).max(30).regex(/^\d+$/).optional() };
const text = z.string().max(4096).nullable().optional();
const contact = z.object({ id, archived: z.boolean(), properties: z.object({ email: text, firstname: text, lastname: text, phone: text }),
  createdAt: z.iso.datetime().optional(), updatedAt: z.iso.datetime().optional() });
const company = z.object({ id, archived: z.boolean(), properties: z.object({ name: text, domain: text }),
  createdAt: z.iso.datetime().optional(), updatedAt: z.iso.datetime().optional() });
const contactFields = 'email,firstname,lastname,phone';
const companyFields = 'name,domain';
const editFields = {
  firstname: z.string().min(1).max(100).optional(), lastname: z.string().min(1).max(100).optional(),
  phone: z.string().min(1).max(40).regex(/^[0-9+(). x-]+$/).optional(),
};
function checked<T>(schema: z.ZodType<T>, raw: unknown): T {
  const value = schema.safeParse(raw);
  if (!value.success) throw new AppError('PROVIDER_ERROR', 'HubSpot returned an unsupported response.', 502);
  return value.data;
}
function meta(slug: string, title: string, description: string, risk: 'read' | 'write', permission: string, example: Record<string, unknown>) {
  return { slug, toolkit: 'hubspot', title, description, risk, requiredPermissions: [permission], example };
}
async function list<T>(http: ProviderHttp, kind: 'contacts' | 'companies', schema: z.ZodType<T>, args: { limit: number; cursor?: string | undefined }) {
  const query = new URLSearchParams({ limit: String(args.limit), archived: 'false', properties: kind === 'contacts' ? contactFields : companyFields, ...(args.cursor ? { after: args.cursor } : {}) });
  return checked(z.object({ results: z.array(schema).max(100),
    paging: z.object({ next: z.object({ after: pageArgs.cursor }).optional() }).optional(),
  }), (await http.request({ method: 'GET', path: `/crm/v3/objects/${kind}?${query}`, safeRead: true })).data);
}
export const hubspotTools = [
  defineTool(meta('hubspot_list_contacts', 'List contacts', 'List one bounded page of non-archived contacts. Only email/name/phone fields are returned; no arbitrary properties, associations or paging links.', 'read', hubspotPermissions[0], { limit: 20 }),
    z.strictObject(pageArgs), async (ctx, args) => {
      const value = await list(ctx.http, 'contacts', contact, args);
      return { requestId: ctx.requestId, data: value.results, ...(value.paging?.next?.after ? { nextCursor: value.paging.next.after } : {}) };
    }),
  defineTool(meta('hubspot_get_contact', 'Get contact', 'Get one contact by numeric record ID with a fixed property projection; no email lookup or arbitrary property selection.', 'read', hubspotPermissions[0], { contactId: '101' }),
    z.strictObject({ contactId: id }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(contact, (await ctx.http.request({ method: 'GET', path: `/crm/v3/objects/contacts/${args.contactId}?properties=${contactFields}&archived=false`, safeRead: true })).data) })),
  defineTool(meta('hubspot_list_companies', 'List companies', 'List one bounded page of non-archived company IDs/names/domains. No recursive association or website fetching.', 'read', hubspotPermissions[1], { limit: 20 }),
    z.strictObject(pageArgs), async (ctx, args) => {
      const value = await list(ctx.http, 'companies', company, args);
      return { requestId: ctx.requestId, data: value.results, ...(value.paging?.next?.after ? { nextCursor: value.paging.next.after } : {}) };
    }),
  defineTool(meta('hubspot_get_company', 'Get company', 'Get one company by numeric record ID, returning only its name and domain. Domains remain data and are never fetched.', 'read', hubspotPermissions[1], { companyId: '201' }),
    z.strictObject({ companyId: id }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(company, (await ctx.http.request({ method: 'GET', path: `/crm/v3/objects/companies/${args.companyId}?properties=${companyFields}&archived=false`, safeRead: true })).data) })),
  defineTool(meta('hubspot_create_contact', 'Create contact', 'Create one contact with required email and optional name/phone. May trigger existing CRM automations; no marketing consent, lifecycle changes or associations. Duplicate conflicts are not retried.', 'write', hubspotPermissions[2], { email: 'fixture@example.test', firstname: 'Fixture' }),
    z.strictObject({ email: z.email().max(254), ...editFields }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(contact,
      (await ctx.http.request({ method: 'POST', path: '/crm/v3/objects/contacts', safeRead: false, body: { properties: args, associations: [] } })).data) })),
  defineTool(meta('hubspot_update_contact', 'Update contact', 'Patch only name/phone on one explicit record. No email identity change, clearing fields, lifecycle/consent changes or arbitrary properties. May trigger CRM automations. No conditional-write guarantee or automatic retry.', 'write', hubspotPermissions[2], { contactId: '101', firstname: 'Reviewed fixture name' }),
    z.strictObject({ contactId: id, ...editFields }).refine(args => args.firstname !== undefined || args.lastname !== undefined || args.phone !== undefined, 'Provide a contact change.'),
    async (ctx, args) => {
      const { contactId, ...properties } = args;
      return { requestId: ctx.requestId, data: checked(contact, (await ctx.http.request({ method: 'PATCH', path: `/crm/v3/objects/contacts/${contactId}`, safeRead: false, body: { properties } })).data) };
    }),
];
export async function identifyHubspot(http: ProviderHttp, config: { clientId: string; clientSecret: string; accessToken: string }) {
  const result = checked(z.object({ active: z.boolean(), hub_id: z.number().int().positive().safe().optional(), user_id: z.number().int().positive().safe().optional(),
    client_id: z.string().max(256).optional(), scopes: z.array(z.string().max(200)).max(100).optional(), token_use: z.string().max(40).optional(),
  }), (await http.request({ method: 'POST', path: '/oauth/2026-09/token/introspect', safeRead: true,
    form: { client_id: config.clientId, client_secret: config.clientSecret, token: config.accessToken, token_type_hint: 'access_token' },
  })).data);
  if (!result.active || !result.hub_id || !result.user_id || result.client_id !== config.clientId || result.token_use !== 'access_token') throw new AppError('RECONNECT_REQUIRED', 'HubSpot authorization is inactive or does not match this app.', 403);
  if (!result.scopes) throw new AppError('PERMISSION_REQUIRED', 'HubSpot permissions could not be verified.', 403);
  return { reference: `${result.hub_id}:${result.user_id}`, label: null, permissions: hubspotPermissions.filter(permission => result.scopes!.includes(permission)) };
}
