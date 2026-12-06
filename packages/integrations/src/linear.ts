import { z } from 'zod';
import { defineTool, type AuthorizedProviderContext, type ProviderHttp } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';
export const linearManifest = {
  slug: 'linear', version: '1.0.0', apiVersion: 'GraphQL schema reviewed 2026-12-05',
  allowedHosts: ['api.linear.app'], auth: 'OAuth user authorization or encrypted personal API key. OAuth uses Bearer; personal keys use the raw Authorization value.',
  permissions: ['read', 'issues:create', 'comments:create'],
  docs: ['https://linear.app/developers/graphql', 'https://linear.app/developers/pagination', 'https://linear.app/developers/oauth-2-0-authentication', 'https://github.com/linear/linear/blob/master/packages/sdk/src/schema.graphql'],
} as const;
export const linearDocuments = Object.freeze({
  viewer: 'query ConnectHubViewer { viewer { id name } }',
  teams: 'query ConnectHubTeams($first:Int!,$after:String) { teams(first:$first,after:$after) { nodes { id name } pageInfo { hasNextPage endCursor } } }',
  issues: 'query ConnectHubIssues($first:Int!,$after:String,$teamId:String!) { team(id:$teamId) { issues(first:$first,after:$after) { nodes { id title description } pageInfo { hasNextPage endCursor } } } }',
  issue: 'query ConnectHubIssue($id:String!) { issue(id:$id) { id title description } }',
  projects: 'query ConnectHubProjects($first:Int!,$after:String) { projects(first:$first,after:$after) { nodes { id name } pageInfo { hasNextPage endCursor } } }',
  createIssue: 'mutation ConnectHubIssueCreate($input:IssueCreateInput!) { issueCreate(input:$input) { success issue { id title description } } }',
  createComment: 'mutation ConnectHubCommentCreate($input:CommentCreateInput!) { commentCreate(input:$input) { success comment { id body } } }',
});
const pagination = { limit: z.number().int().min(1).max(100).default(20), cursor: z.string().min(1).max(1024).regex(/^[A-Za-z0-9_+/=.-]+$/).optional() };
const issue = z.object({ id: z.uuid(), title: z.string().max(4096), description: z.string().max(65536).nullable().optional() });
const named = z.object({ id: z.uuid(), name: z.string().max(4096) });
const pageInfo = z.object({ hasNextPage: z.boolean(), endCursor: z.string().min(1).max(1024).nullable() });
const sample = '12345678-1234-4234-8234-123456789abc';
function checked<T>(schema: z.ZodType<T>, raw: unknown): T {
  const result = schema.safeParse(raw);
  if (!result.success) throw new AppError('PROVIDER_ERROR', 'Linear returned an unsupported response.', 502);
  return result.data;
}
export async function linearRequest(http: ProviderHttp, document: keyof typeof linearDocuments, variables: Record<string, unknown>, write = false) {
  const response = await http.request({ method: 'POST', path: '/graphql', body: { query: linearDocuments[document], variables }, safeRead: !write });
  const result = checked(z.object({ data: z.record(z.string(), z.unknown()).nullable().optional(), errors: z.array(z.object({ message: z.string() }).passthrough()).optional() }), response.data);
  if (result.errors?.length || !result.data) throw new AppError('PROVIDER_ERROR', 'Linear rejected the operation. Verify permissions and team access; writes are never automatically retried.', 502);
  return result.data;
}
function meta(slug: string, title: string, description: string, risk: 'read' | 'write', permissions: string[], example: Record<string, unknown>) { return { slug, toolkit: 'linear', title, description, risk, requiredPermissions: permissions, example }; }
function paged<T>(ctx: AuthorizedProviderContext, schema: z.ZodType<T>, raw: unknown) {
  const value = checked(z.object({ nodes: z.array(schema).max(100), pageInfo }), raw);
  return { requestId: ctx.requestId, data: value.nodes, ...(value.pageInfo.hasNextPage && value.pageInfo.endCursor ? { nextCursor: value.pageInfo.endCursor } : {}) };
}
export const linearTools = [
  defineTool(meta('linear_list_teams', 'List teams', 'List one bounded page of visible teams.', 'read', ['read'], { limit: 20 }), z.strictObject(pagination), async (ctx, args) => {
    const data = await linearRequest(ctx.http, 'teams', { first: args.limit, after: args.cursor ?? null });
    return paged(ctx, named, data.teams);
  }),
  defineTool(meta('linear_list_issues', 'List issues', 'List one bounded page of issues in an explicitly selected team.', 'read', ['read'], { teamId: sample, limit: 20 }), z.strictObject({ teamId: z.uuid(), ...pagination }), async (ctx, args) => {
    const data = await linearRequest(ctx.http, 'issues', { teamId: args.teamId, first: args.limit, after: args.cursor ?? null });
    const team = checked(z.object({ issues: z.unknown() }), data.team);
    return paged(ctx, issue, team.issues);
  }),
  defineTool(meta('linear_get_issue', 'Get issue', 'Get a visible issue by its immutable UUID. No arbitrary query or shorthand path is accepted.', 'read', ['read'], { issueId: sample }), z.strictObject({ issueId: z.uuid() }), async (ctx, args) => ({ requestId: ctx.requestId, data: checked(issue, (await linearRequest(ctx.http, 'issue', { id: args.issueId })).issue) })),
  defineTool(meta('linear_list_projects', 'List projects', 'List one bounded page of projects visible to the connected user.', 'read', ['read'], { limit: 20 }), z.strictObject(pagination), async (ctx, args) => paged(ctx, named, (await linearRequest(ctx.http, 'projects', { first: args.limit, after: args.cursor ?? null })).projects)),
  defineTool(meta('linear_create_issue', 'Create issue', 'Create a titled issue in an explicit team. May notify members; requires write opt-in. No arbitrary mutation fields.', 'write', ['issues:create'], { teamId: sample, title: 'Fixture issue' }), z.strictObject({ teamId: z.uuid(), title: z.string().min(1).max(256), description: z.string().max(4096).optional() }), async (ctx, args) => {
    const value = checked(z.object({ success: z.literal(true), issue }), (await linearRequest(ctx.http, 'createIssue', { input: args }, true)).issueCreate);
    return { requestId: ctx.requestId, data: value.issue };
  }),
  defineTool(meta('linear_create_comment', 'Create comment', 'Create one issue comment. May notify collaborators; requires explicit write opt-in and no automatic retries.', 'write', ['comments:create'], { issueId: sample, body: 'Fixture-only comment.' }), z.strictObject({ issueId: z.uuid(), body: z.string().min(1).max(4096) }), async (ctx, args) => {
    const value = checked(z.object({ success: z.literal(true), comment: z.object({ id: z.uuid(), body: z.string().max(65536) }) }), (await linearRequest(ctx.http, 'createComment', { input: args }, true)).commentCreate);
    return { requestId: ctx.requestId, data: value.comment };
  }),
];
export async function identifyLinear(http: ProviderHttp) {
  const viewer = checked(z.object({ id: z.uuid(), name: z.string().min(1).max(80) }), (await linearRequest(http, 'viewer', {})).viewer);
  return { reference: viewer.id, label: viewer.name };
}
