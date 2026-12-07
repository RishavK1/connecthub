import { z } from 'zod';
import { AppError, parseInput, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { ownedProject, type Database } from '../../../../../packages/database/src/index.ts';
import { plans } from '../../../../../packages/config/src/index.ts';
import { effectivePlan } from '../workspaces/service.ts';
const query = z.strictObject({ days: z.enum(['7', '30']).default('7'), project: z.uuid().optional() });
export function usageService(db: Database, source: 'fixture' | 'live' = 'fixture') {
  return async (principal: Principal, raw: Record<string, string>) => {
    const input = parseInput(query, raw);
    const plan = await effectivePlan(db, principal.workspaceId);
    const limits = plans[plan];
    if (Number(input.days) > limits.historyDays) throw new AppError('FORBIDDEN', 'The current plan displays seven days of history.', 403);
    if (input.project) await ownedProject(db, principal, input.project);
    const totals = await db.query(
      `SELECT count(*)::int AS admitted,count(*) FILTER(WHERE status='success')::int AS success,
       count(*) FILTER(WHERE status='error')::int AS errors,count(*) FILTER(WHERE status='unknown')::int AS unknown,
       percentile_cont(0.5) WITHIN GROUP(ORDER BY duration_ms) AS p50_ms,
       percentile_cont(0.95) WITHIN GROUP(ORDER BY duration_ms) AS p95_ms
       FROM tool_calls WHERE workspace_id=$1 AND started_at>=now()-make_interval(days=>$2) AND ($3::uuid IS NULL OR project_id=$3)`,
      [principal.workspaceId, Number(input.days), input.project ?? null],
    );
    const month = await db.query("SELECT admitted_count FROM usage_months WHERE workspace_id=$1 AND month_start=date_trunc('month',now() AT TIME ZONE 'UTC')::date", [principal.workspaceId]);
    const topApps = await db.query(
      `SELECT toolkit_slug,count(*)::int AS admitted FROM tool_calls WHERE workspace_id=$1
       AND started_at>=now()-make_interval(days=>$2) AND ($3::uuid IS NULL OR project_id=$3)
       GROUP BY toolkit_slug ORDER BY admitted DESC,toolkit_slug LIMIT 8`, [principal.workspaceId, Number(input.days), input.project ?? null],
    );
    return { ...totals.rows[0], days: Number(input.days), plan, monthlyAdmitted: month.rows[0]?.admitted_count ?? 0, quota: limits.invocations, topApps: topApps.rows, source: source === 'live' ? 'live_provider_activity' : 'local_fixture_activity' };
  };
}
