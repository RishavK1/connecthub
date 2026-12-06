import type { PoolClient } from 'pg';
const childTables = ['project_defaults', 'project_tool_policies', 'mcp_api_keys', 'mcp_grants', 'oauth_transactions', 'tool_calls', 'audit_events'] as const;
export async function processOneLocalDeletion(client: PoolClient) {
  const jobs = await client.query<{ workspace_id: string }>(
    `SELECT j.workspace_id FROM deletion_jobs j JOIN workspaces w ON w.id=j.workspace_id
     WHERE j.state IN ('pending','running') AND j.next_attempt_at<=now() AND w.state='deleting'
     ORDER BY j.next_attempt_at,j.workspace_id LIMIT 1 FOR UPDATE OF j,w SKIP LOCKED`,
  );
  const job = jobs.rows[0];
  if (!job) return { processed: false, removed: 0, complete: false };
  const workspaceId = job.workspace_id;
  const live = await client.query("SELECT id FROM connected_accounts WHERE workspace_id=$1 AND source='live' LIMIT 1", [workspaceId]);
  if (live.rowCount) {
    await client.query("UPDATE deletion_jobs SET state='blocked',last_error_code='UPSTREAM_REVOCATION_PENDING',attempts=attempts+1 WHERE workspace_id=$1", [workspaceId]);
    return { processed: true, removed: 0, complete: false };
  }
  await client.query("UPDATE deletion_jobs SET state='running',attempts=attempts+1 WHERE workspace_id=$1", [workspaceId]);
  let removed = 0;
  // Constant SQL identifiers only, each statement removes at most 100 rows.
  for (const table of childTables) {
    const result = await client.query(`DELETE FROM ${table} WHERE ctid IN (SELECT ctid FROM ${table} WHERE workspace_id=$1 LIMIT 100)`, [workspaceId]);
    removed += result.rowCount ?? 0;
  }
  // Respect references when a child batch has not drained yet.
  const accounts = await client.query(
    `DELETE FROM connected_accounts a WHERE a.ctid IN
     (SELECT a.ctid FROM connected_accounts a WHERE a.workspace_id=$1 AND a.source='fixture'
      AND NOT EXISTS(SELECT 1 FROM project_defaults d WHERE d.workspace_id=a.workspace_id AND d.connected_account_id=a.id)
      ORDER BY a.created_at,a.id LIMIT 100)`, [workspaceId],
  );
  removed += accounts.rowCount ?? 0;
  const auth = await client.query(
    `DELETE FROM auth_configs a WHERE a.ctid IN
     (SELECT a.ctid FROM auth_configs a WHERE a.workspace_id=$1
      AND NOT EXISTS(SELECT 1 FROM connected_accounts c WHERE c.workspace_id=a.workspace_id AND c.auth_config_id=a.id)
      ORDER BY a.id LIMIT 100)`, [workspaceId],
  );
  removed += auth.rowCount ?? 0;
  const credentials = await client.query(
    `DELETE FROM credentials c WHERE c.ctid IN
     (SELECT c.ctid FROM credentials c WHERE c.workspace_id=$1
      AND NOT EXISTS(SELECT 1 FROM connected_accounts a WHERE a.workspace_id=c.workspace_id AND a.credential_id=c.id)
      AND NOT EXISTS(SELECT 1 FROM auth_configs a WHERE a.workspace_id=c.workspace_id AND a.encrypted_secret_id=c.id)
      AND NOT EXISTS(SELECT 1 FROM oauth_transactions o WHERE o.workspace_id=c.workspace_id AND o.verifier_credential_id=c.id)
      ORDER BY c.created_at,c.id LIMIT 100)`, [workspaceId],
  );
  removed += credentials.rowCount ?? 0;
  const remaining = await client.query(
    `SELECT
      (SELECT count(*) FROM connected_accounts WHERE workspace_id=$1)+
      (SELECT count(*) FROM credentials WHERE workspace_id=$1)+
      (SELECT count(*) FROM auth_configs WHERE workspace_id=$1)+
      (SELECT count(*) FROM project_defaults WHERE workspace_id=$1)+
      (SELECT count(*) FROM project_tool_policies WHERE workspace_id=$1)+
      (SELECT count(*) FROM mcp_api_keys WHERE workspace_id=$1)+
      (SELECT count(*) FROM mcp_grants WHERE workspace_id=$1)+
      (SELECT count(*) FROM oauth_transactions WHERE workspace_id=$1)+
      (SELECT count(*) FROM tool_calls WHERE workspace_id=$1)+
      (SELECT count(*) FROM audit_events WHERE workspace_id=$1) AS count`, [workspaceId],
  );
  if (Number(remaining.rows[0].count) !== 0) return { processed: true, removed, complete: false };
  const projects = await client.query('DELETE FROM projects WHERE id IN (SELECT id FROM projects WHERE workspace_id=$1 ORDER BY id LIMIT 100)', [workspaceId]);
  removed += projects.rowCount ?? 0;
  const pendingProjects = await client.query('SELECT id FROM projects WHERE workspace_id=$1 LIMIT 1', [workspaceId]);
  if (pendingProjects.rowCount) return { processed: true, removed, complete: false };
  // Keep an access-denial tombstone and minimal billing records. Never silently
  // claim complete personal-data erasure before legal/backup retention review.
  await client.query('DELETE FROM usage_months WHERE workspace_id=$1', [workspaceId]);
  await client.query("UPDATE workspaces SET name='Deleted workspace' WHERE id=$1 AND state='deleting'", [workspaceId]);
  await client.query("UPDATE users SET display_name='Deleted account' WHERE id=(SELECT owner_user_id FROM workspaces WHERE id=$1) AND deleted_at IS NOT NULL", [workspaceId]);
  await client.query("UPDATE deletion_jobs SET state='complete',last_error_code=NULL WHERE workspace_id=$1", [workspaceId]);
  return { processed: true, removed, complete: true };
}
