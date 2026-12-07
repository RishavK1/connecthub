import { z } from 'zod';
import { AppError, parseInput, type Principal, type ProjectPrincipal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { implementedTools } from '../../../../../packages/integrations/src/registry.ts';
import { implementedToolkitSlugs } from '../../../../../packages/integrations/src/registry.ts';
export const policySchema = z.strictObject({
  mode: z.enum(['direct', 'discovery']),
  toolkit: z.enum(implementedToolkitSlugs).optional(),
  enabledTools: z.array(z.string().min(1).max(100)).max(48),
  writeTools: z.array(z.string().min(1).max(100)).max(16),
  acknowledgedAccountId: z.uuid().optional(),
  acknowledgedAccounts: z.array(z.strictObject({ toolkit: z.string().min(1).max(80), accountId: z.uuid() })).max(8).optional(),
  confirmWriteRisk: z.boolean().default(false),
});
export function policyService(db: Database, source: 'fixture' | 'live' = 'fixture', githubReadOnly = false) {
  async function permitted(principal: ProjectPrincipal, query: string | null = null, limit = 48) {
    await ownedProject(db, principal, principal.projectId);
    const result = await db.query<{ slug: string }>(
      `SELECT t.slug FROM project_tool_policies p JOIN tools t ON t.id=p.tool_id
       JOIN project_defaults d ON d.project_id=p.project_id AND d.workspace_id=p.workspace_id AND d.toolkit_slug=t.toolkit_slug
       JOIN connected_accounts a ON a.id=d.connected_account_id AND a.workspace_id=d.workspace_id AND a.project_id=d.project_id AND a.toolkit_slug=d.toolkit_slug
       WHERE p.workspace_id=$1 AND p.project_id=$2 AND p.enabled AND t.status='active' AND a.status='active' AND a.owner_user_id=$3
       AND a.scopes @> t.required_permissions AND a.source=$8
       AND (t.risk='read' OR (p.write_enabled AND $4::boolean))
       AND ($5::jsonb IS NULL OR $5::jsonb ? t.slug)
       AND ($6::text IS NULL OR t.slug=lower($6) OR t.search_document @@ plainto_tsquery('simple',$6) OR t.slug % lower($6) OR t.title % $6)
       ORDER BY (t.slug=lower($6)) DESC NULLS LAST,
         CASE WHEN $6::text IS NULL THEN 0 ELSE ts_rank(t.search_document,plainto_tsquery('simple',$6)) END DESC,t.slug
       LIMIT $7`,
      [principal.workspaceId, principal.projectId, principal.userId, principal.allowWrite,
        principal.allowedToolIds ? JSON.stringify(principal.allowedToolIds) : null, query, limit, source],
    );
    return result.rows.map(row => implementedTools.find(tool => tool.slug === row.slug)).filter(tool => tool !== undefined).filter(tool => !githubReadOnly || (tool.toolkit === 'github' && tool.risk === 'read'));
  }
  return {
    async get(principal: Principal, projectId: string) {
      const project = await ownedProject(db, principal, projectId);
      const policies = (await db.query(
        `SELECT t.slug,t.risk,p.enabled,p.write_enabled FROM project_tool_policies p JOIN tools t ON t.id=p.tool_id
         WHERE p.workspace_id=$1 AND p.project_id=$2 ORDER BY t.slug`, [principal.workspaceId, projectId],
      )).rows;
      const defaults = (await db.query('SELECT toolkit_slug,connected_account_id FROM project_defaults WHERE workspace_id=$1 AND project_id=$2', [principal.workspaceId, projectId])).rows;
      return { mode: project.mode, policies, defaults };
    },
    async update(principal: Principal, projectId: string, raw: unknown) {
      const input = parseInput(policySchema, raw);
      if (githubReadOnly && (input.writeTools.length || [...input.enabledTools].some(slug => !implementedTools.some(tool => tool.slug === slug && tool.toolkit === 'github' && tool.risk === 'read')))) throw new AppError('FORBIDDEN', 'Only GitHub read tools are permitted in this development deployment.', 403);
      if ([...input.enabledTools, ...input.writeTools].some(slug => !implementedTools.some(tool => tool.slug === slug)) ||
          input.writeTools.some(slug => !input.enabledTools.includes(slug) || implementedTools.find(tool => tool.slug === slug)?.risk !== 'write')) throw new AppError('INVALID_INPUT', 'Invalid tool policy.');
      if (input.toolkit && [...input.enabledTools, ...input.writeTools].some(slug => implementedTools.find(tool => tool.slug === slug)?.toolkit !== input.toolkit)) throw new AppError('INVALID_INPUT', 'Tool does not belong to the selected integration.');
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const defaults = await client.query(
          `SELECT d.toolkit_slug,d.connected_account_id FROM project_defaults d JOIN connected_accounts a ON a.id=d.connected_account_id
           AND a.workspace_id=d.workspace_id AND a.project_id=d.project_id AND a.toolkit_slug=d.toolkit_slug
           WHERE d.workspace_id=$1 AND d.project_id=$2 AND a.owner_user_id=$3 AND a.status='active' AND a.source=$4`,
          [principal.workspaceId, projectId, principal.userId, source],
        );
        for (const toolkit of new Set(input.writeTools.map(slug => implementedTools.find(tool => tool.slug === slug)!.toolkit))) {
          const accountId = input.acknowledgedAccounts?.find(item => item.toolkit === toolkit)?.accountId ?? (toolkit === 'github' ? input.acknowledgedAccountId : undefined);
          if (!input.confirmWriteRisk || !accountId || !defaults.rows.some(row => row.toolkit_slug === toolkit && row.connected_account_id === accountId)) throw new AppError('FORBIDDEN', 'Review the write risks and confirm the currently selected account before enabling writes.', 403);
        }
        await client.query('UPDATE projects SET mode=$1 WHERE workspace_id=$2 AND id=$3', [input.mode, principal.workspaceId, projectId]);
        for (const tool of implementedTools.filter(tool => !input.toolkit || tool.toolkit === input.toolkit)) await client.query(
          `INSERT INTO project_tool_policies(workspace_id,project_id,tool_id,enabled,write_enabled)
           SELECT $1,$2,id,$4,$5 FROM tools WHERE slug=$3 ON CONFLICT(project_id,tool_id)
           DO UPDATE SET enabled=EXCLUDED.enabled,write_enabled=EXCLUDED.write_enabled,version=project_tool_policies.version+1`,
          [principal.workspaceId, projectId, tool.slug, input.enabledTools.includes(tool.slug), input.writeTools.includes(tool.slug)],
        );
        await audit(client, principal, input.writeTools.length ? 'tool_policy.write_opt_in' : 'tool_policy.update', 'project', projectId);
        return { saved: true };
      });
    },
    visible: (principal: ProjectPrincipal) => permitted(principal),
    async search(principal: ProjectPrincipal, raw: unknown) {
      const input = parseInput(z.strictObject({ query: z.string().trim().min(1).max(200), limit: z.number().int().min(1).max(25).default(10) }), raw);
      return permitted(principal, input.query, input.limit);
    },
  };
}
