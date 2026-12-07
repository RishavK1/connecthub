import { z } from 'zod';
import { defineTool, type AuthorizedProviderContext, type NormalizedResult } from '../../integration-core/src/index.ts';
import { AppError } from '../../contracts/src/index.ts';
import { InstallationChoiceRequired } from '../../integration-core/src/oauth.ts';
export const githubManifest = {
  slug: 'github', version: '1.0.0', apiVersion: '2026-03-10', allowedHosts: ['api.github.com'],
  auth: 'GitHub App expiring user token with an accessible installation. No personal access token connection in v1.',
  permissions: ['metadata:read', 'issues:read', 'issues:write'],
  docs: [
    'https://docs.github.com/en/rest/apps/installations',
    'https://docs.github.com/en/rest/issues/issues',
    'https://docs.github.com/en/rest/issues/comments',
    'https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app',
  ],
} as const;
const segment = z.string().min(1).max(100).regex(/^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/).refine(value => value !== '.' && value !== '..');
const repo = { owner: segment, repo: segment };
const pagination = { limit: z.number().int().min(1).max(100).default(20), cursor: z.string().regex(/^[1-9]\d{0,5}$/).max(6).default('1') };
const number = z.number().int().min(1).max(2_147_483_647);
const repository = z.object({ id: z.number().int(), full_name: z.string().max(210), private: z.boolean(), description: z.string().max(4096).nullable().optional() });
const issue = z.object({ id: z.number().int(), number, title: z.string().max(4096), state: z.string().max(32), body: z.string().max(65_536).nullable().optional() });
const comment = z.object({ id: z.number().int(), body: z.string().max(65_536) });
function output<T>(schema: z.ZodType<T>, data: unknown): T {
  const parsed = schema.safeParse(data);
  if (!parsed.success) throw new AppError('PROVIDER_ERROR', 'Provider response did not match the supported contract.', 502);
  return parsed.data;
}
function result(ctx: AuthorizedProviderContext, data: unknown): NormalizedResult { return { data, requestId: ctx.requestId }; }
const metadata = (slug: string, title: string, description: string, risk: 'read' | 'write', permissions: string[], example: Record<string, unknown>) => ({ slug, toolkit: 'github', title, description, risk, requiredPermissions: permissions, example });
export const githubTools = [
  defineTool(metadata('github_list_repositories', 'List repositories', 'List one bounded page of repositories accessible to the selected GitHub App installation.', 'read', ['metadata:read'], { limit: 20 }), z.strictObject(pagination), async (ctx, args) => {
    const response = await ctx.http.request({ method: 'GET', path: `/user/installations/${ctx.installationId}/repositories?per_page=${args.limit}&page=${args.cursor}`, safeRead: true });
    const data = output(z.object({ repositories: z.array(repository).max(100), total_count: z.number().int().min(0) }), response.data);
    return { ...result(ctx, data.repositories), ...(Number(args.cursor) * args.limit < data.total_count && Number(args.cursor) < 999999 ? { nextCursor: String(Number(args.cursor) + 1) } : {}) };
  }),
  defineTool(metadata('github_get_repository', 'Get repository', 'Get bounded metadata for one installed repository.', 'read', ['metadata:read'], { owner: 'fixture', repo: 'example' }), z.strictObject(repo), async (ctx, args) => result(ctx, output(repository, (await ctx.http.request({ method: 'GET', path: `/repos/${args.owner}/${args.repo}`, safeRead: true })).data))),
  defineTool(metadata('github_list_issues', 'List issues', 'List one repository issue page. GitHub may include pull requests in this response.', 'read', ['issues:read'], { owner: 'fixture', repo: 'example', limit: 20 }), z.strictObject({ ...repo, ...pagination, state: z.enum(['open', 'closed', 'all']).default('open') }), async (ctx, args) => {
    const data = output(z.array(issue).max(100), (await ctx.http.request({ method: 'GET', path: `/repos/${args.owner}/${args.repo}/issues?per_page=${args.limit}&page=${args.cursor}&state=${args.state}`, safeRead: true })).data);
    return { ...result(ctx, data), ...(data.length === args.limit && Number(args.cursor) < 999999 ? { nextCursor: String(Number(args.cursor) + 1) } : {}) };
  }),
  defineTool(metadata('github_get_issue', 'Get issue', 'Get one issue by repository and number.', 'read', ['issues:read'], { owner: 'fixture', repo: 'example', issueNumber: 1 }), z.strictObject({ ...repo, issueNumber: number }), async (ctx, args) => result(ctx, output(issue, (await ctx.http.request({ method: 'GET', path: `/repos/${args.owner}/${args.repo}/issues/${args.issueNumber}`, safeRead: true })).data))),
  defineTool(metadata('github_create_issue', 'Create issue', 'Create an issue in the selected account. May notify repository participants. Requires explicit write opt-in.', 'write', ['issues:write'], { owner: 'fixture', repo: 'example', title: 'Local fixture issue', body: 'This is fixture content.' }), z.strictObject({ ...repo, title: z.string().min(1).max(256), body: z.string().max(4096).optional() }), async (ctx, args) => result(ctx, output(issue, (await ctx.http.request({ method: 'POST', path: `/repos/${args.owner}/${args.repo}/issues`, body: { title: args.title, ...(args.body === undefined ? {} : { body: args.body }) }, safeRead: false })).data))),
  defineTool(metadata('github_add_issue_comment', 'Add issue comment', 'Post plain text to an issue. May notify participants. Requires explicit write opt-in; no automatic retry.', 'write', ['issues:write'], { owner: 'fixture', repo: 'example', issueNumber: 1, body: 'Local fixture comment.' }), z.strictObject({ ...repo, issueNumber: number, body: z.string().min(1).max(4096) }), async (ctx, args) => result(ctx, output(comment, (await ctx.http.request({ method: 'POST', path: `/repos/${args.owner}/${args.repo}/issues/${args.issueNumber}/comments`, body: { body: args.body }, safeRead: false })).data))),
];
export async function identifyGithub(ctx: AuthorizedProviderContext) {
  const identity = output(z.object({ id: z.number().int().positive(), login: z.string().min(1).max(80) }), (await ctx.http.request({ method: 'GET', path: '/user', safeRead: true })).data);
  const installations = output(z.object({ total_count: z.number().int().nonnegative().optional(), installations: z.array(z.object({ id: number, suspended_at: z.string().nullable(), account: z.object({ id: z.number().int().positive(), login: z.string().min(1).max(100).optional() }).optional(), permissions: z.object({ metadata: z.enum(['read', 'write']).optional(), issues: z.enum(['read', 'write']).optional() }) })).max(100) }),
    (await ctx.http.request({ method: 'GET', path: '/user/installations?per_page=100&page=1', safeRead: true })).data);
  const active = installations.installations.filter(item => !item.suspended_at);
  // A zero ID means discover from the authorized user's App installations.
  // Never guess between accounts or choose from an incomplete bounded page.
  const complete = installations.total_count === undefined ? installations.installations.length < 100 : installations.total_count <= installations.installations.length;
  if (ctx.installationId === 0 && complete && active.length === 0) throw new InstallationChoiceRequired([]);
  if (ctx.installationId === 0 && complete && active.length > 1) throw new InstallationChoiceRequired(active.map(item => ({ id: item.id, label: item.account?.login ?? 'GitHub account' })));
  const candidates = complete && active.length === 1 ? active : [];
  const installation = ctx.installationId === 0 ? candidates[0] : active.find(item => item.id === ctx.installationId);
  if (!installation) throw new AppError('PERMISSION_REQUIRED', active.length ? 'Multiple GitHub organizations require an account-selection flow that is not available yet. Your connection was not saved.' : 'Install the configured GitHub App on your GitHub account, select its repositories, then connect again.', 403);
  const permissions = ['metadata:read'];
  if (installation.permissions.issues) permissions.push('issues:read');
  if (installation.permissions.issues === 'write') permissions.push('issues:write');
  return { reference: String(identity.id), label: identity.login, permissions, installationId: installation.id };
}
