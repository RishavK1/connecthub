import { z } from 'zod';
import type { Database } from '../../../../../packages/database/src/index.ts';
import { AppError, parseInput, type Principal } from '../../../../../packages/contracts/src/index.ts';
const catalogQuery = z.strictObject({
  q: z.string().trim().max(200).default(''),
  category: z.string().max(80).optional(),
  connected: z.enum(['true', 'false']).default('false'),
  sort: z.enum(['alphabetical', 'popular']).default('popular'),
  cursor: z.string().regex(/^\d{1,6}$/).default('0'),
  limit: z.string().regex(/^\d{1,3}$/).default('20').transform(Number).refine(n => n >= 1 && n <= 100),
});
export function registryService(db: Database, options: { source?: 'fixture' | 'live'; oauthProviders?: readonly string[]; githubAppSlug?: string } = {}) {
  const source = options.source ?? 'fixture';
  const configured = new Set(options.oauthProviders ?? []);
  const availability = <T extends { slug: string; availability: string }>(row: T) => source === 'fixture' ? { ...row, oauthAvailable: false } :
    { ...row, availability: configured.has(row.slug) ? 'available' : 'unavailable', oauthAvailable: configured.has(row.slug) };
  return {
    async list(principal: Principal, input: Record<string, string>) {
      const query = parseInput(catalogQuery, input);
      const result = await db.query(
        `SELECT t.slug,t.name,t.description,t.category,t.auth_types,t.availability,
        EXISTS(SELECT 1 FROM connected_accounts a WHERE a.workspace_id=$1 AND a.toolkit_slug=t.slug AND a.status='active' AND a.source=$7) AS connected
        FROM toolkits t
        WHERE ($2='' OR t.search_document @@ plainto_tsquery('simple',$2) OR t.name % $2 OR t.slug=$2)
        AND ($3::text IS NULL OR t.category=$3)
        AND ($4::boolean=false OR EXISTS(SELECT 1 FROM connected_accounts a WHERE a.workspace_id=$1 AND a.toolkit_slug=t.slug AND a.status='active' AND a.source=$7))
        ORDER BY (t.slug=$2) DESC, ${query.sort === 'popular' ? 't.curated_rank' : 't.name'},t.slug LIMIT $5 OFFSET $6`,
        [principal.workspaceId, query.q, query.category ?? null, query.connected === 'true', query.limit + 1, Number(query.cursor), source],
      );
      return { items: result.rows.slice(0, query.limit).map(availability), nextCursor: result.rows.length > query.limit ? String(Number(query.cursor) + query.limit) : null };
    },
    async detail(slug: string) {
      const result = await db.query('SELECT slug,name,description,category,auth_types,availability FROM toolkits WHERE slug=$1', [slug]);
      if (!result.rows[0]) throw new AppError('NOT_FOUND', 'Integration unavailable.', 404);
      const tools = await db.query(
        `SELECT t.slug,t.title,t.description,t.risk,t.required_permissions,v.schema FROM tools t
         JOIN tool_versions v ON v.tool_id=t.id AND v.version=t.current_version WHERE t.toolkit_slug=$1 ORDER BY t.slug`, [slug],
      );
      const toolkit = availability(result.rows[0]);
      return { ...toolkit, tools: tools.rows,
        installationUrl: slug === 'github' && source === 'live' && configured.has('github') && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(options.githubAppSlug ?? '') ? `https://github.com/apps/${options.githubAppSlug}/installations/new` : null,
        unavailableReason: toolkit.availability === 'unavailable' ?
        (source === 'live' ? 'Provider OAuth is not configured in this environment. The operator must configure the reviewed provider app before connecting an account.' : 'Provider adapter is not enabled.') : null };
    },
  };
}
