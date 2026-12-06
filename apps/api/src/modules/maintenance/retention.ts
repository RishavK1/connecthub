import type { PoolClient } from 'pg';

// Metadata retention is fixed at 90 days by the approved architecture. Run in
// bounded batches so maintenance never becomes an unbounded delete. Payment
// records and audit entries under an explicit legal hold are not handled here;
// legal-hold support remains an owner/legal review gate.
export async function pruneExpiredMetadata(client: PoolClient, limit = 500) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new Error('Retention batch must be 1–1000 rows.');
  const calls = await client.query(
    `DELETE FROM tool_calls WHERE ctid IN (
       SELECT ctid FROM tool_calls WHERE started_at < now()-interval '90 days'
       ORDER BY started_at,id LIMIT $1)`, [limit],
  );
  const audit = await client.query(
    `DELETE FROM audit_events WHERE ctid IN (
       SELECT ctid FROM audit_events WHERE timestamp < now()-interval '90 days'
       ORDER BY timestamp,id LIMIT $1)`, [limit],
  );
  return { callsRemoved: calls.rowCount ?? 0, auditRemoved: audit.rowCount ?? 0 };
}
