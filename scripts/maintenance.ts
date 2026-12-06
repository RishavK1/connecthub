import { parseConfig } from '../packages/config/src/index.ts';
import { createPool, transaction } from '../packages/database/src/index.ts';
import { processOneLocalDeletion } from '../apps/api/src/modules/maintenance/deletion.ts';
import { expireOAuthTransactions } from '../apps/api/src/modules/maintenance/oauth.ts';
import { pruneExpiredMetadata } from '../apps/api/src/modules/maintenance/retention.ts';
import { createLocalBilling } from '../apps/api/src/modules/billing/local.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local') throw new Error('Nonlocal maintenance gated until upstream revocation and retention review pass.');
const db = createPool(config.DATABASE_URL);
try {
  await transaction(db, async client => {
    const lease = await client.query<{ locked: boolean }>("SELECT pg_try_advisory_xact_lock(hashtext('connecthub:maintenance')) AS locked");
    if (!lease.rows[0]?.locked) return;
    const stale = await client.query(
      `UPDATE tool_calls SET status='unknown',error_code='OUTCOME_UNKNOWN'
       WHERE id IN (SELECT id FROM tool_calls WHERE status='reserved' AND started_at<now()-interval '1 minute' ORDER BY started_at LIMIT 100)
       RETURNING id`,
    );
    const expired = await expireOAuthTransactions(client);
    const retention = await pruneExpiredMetadata(client);
    // No provider payloads, identifiers, URLs or secrets are printed.
    console.log(`Bounded local maintenance: ${stale.rowCount} unknown calls, ${expired.transactionsRemoved} expired OAuth transactions, ${expired.credentialsRemoved} temporary credentials removed, ${retention.callsRemoved} calls and ${retention.auditRemoved} audit events past 90-day retention.`);
    const deletion = await processOneLocalDeletion(client);
    console.log(`Deletion cleanup: ${deletion.processed ? 'one local job processed' : 'no eligible local job'}; ${deletion.removed} rows removed; local credential cleanup complete: ${deletion.complete}. Identity tombstone/billing/backup retention are not erased by this command.`);
  });
  // Webhook retries use their own durable lease and provider HTTP boundary, so
  // they run outside the maintenance transaction and never hold its locks.
  const { billing, fixture } = await createLocalBilling(config, db);
  try {
    const events = await billing.retryEvents(20);
    console.log(`Billing event retry: ${events.examined} examined, ${events.processed} reconciled from authoritative provider state.`);
  } finally { await fixture.close(); }
} catch { console.error('Maintenance failed. Values suppressed.'); process.exitCode = 1; }
finally { await db.end(); }
