import type { PoolClient } from 'pg';

// Caller owns the transaction and maintenance lease. Limit is fixed so cleanup
// cannot become an unbounded production-table scan/delete.
export async function expireOAuthTransactions(client: PoolClient) {
  const expired = await client.query(
    `DELETE FROM oauth_transactions WHERE state_hash IN
     (SELECT state_hash FROM oauth_transactions WHERE expires_at<now() ORDER BY expires_at,state_hash LIMIT 100 FOR UPDATE SKIP LOCKED)
     RETURNING verifier_credential_id,workspace_id,project_id,provider`,
  );
  let credentialsRemoved = 0;
  for (const row of expired.rows) {
    if (!row.verifier_credential_id) continue;
    const removed = await client.query(
      'DELETE FROM credentials WHERE id=$1 AND workspace_id=$2 AND project_id=$3 AND provider=$4',
      [row.verifier_credential_id, row.workspace_id, row.project_id, `${row.provider}:pkce`],
    );
    credentialsRemoved += removed.rowCount ?? 0;
  }
  return { transactionsRemoved: expired.rowCount ?? 0, credentialsRemoved };
}
