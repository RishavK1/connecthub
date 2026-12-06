import { createHmac } from 'node:crypto';
import type { Config } from '../../../../../packages/config/src/index.ts';
import type { Database } from '../../../../../packages/database/src/index.ts';
import { boundedHttp } from '../../../../../packages/integration-core/src/http.ts';
import { razorpayBillingAdapter } from './razorpay.ts';
import { billingService } from './service.ts';

// Single construction path for fixture billing in the API and the bounded
// maintenance job. The fixture is local-only; the adapter is never enabled
// outside APP_MODE=local.
export async function createLocalBilling(config: Config, db: Database) {
  const local = config.APP_MODE === 'local';
  if (!local) throw new Error('Fixture billing construction forbidden outside local mode');
  const { startBillingFixture } = await import('../../../../../packages/test-fixtures/src/billing.ts');
  const secret = createHmac('sha256', Buffer.from(config.LOCAL_SESSION_SECRET, 'hex')).update('local-billing-checkout-v1').digest('hex');
  const webhookSecret = createHmac('sha256', Buffer.from(config.LOCAL_SESSION_SECRET, 'hex')).update('local-billing-webhook-v1').digest('hex');
  const fixture = await startBillingFixture(config.APP_MODE, { secret, webhookSecret });
  const snapshot = await db.query(`SELECT s.*,o.id AS operation_id FROM subscriptions s
    JOIN billing_operations o ON o.subscription_id=s.id AND o.workspace_id=s.workspace_id AND o.kind='checkout' AND o.state='complete'
    WHERE s.source='fixture' ORDER BY s.created_at DESC,s.id LIMIT 1000`);
  const payments = await db.query(`SELECT p.* FROM payments p JOIN subscriptions s ON s.id=p.subscription_id AND s.workspace_id=p.workspace_id
    WHERE s.id=ANY($1::uuid[]) AND s.source='fixture' ORDER BY p.paid_at DESC NULLS LAST LIMIT 5000`, [snapshot.rows.map(row => row.id)]);
  fixture.restore({ subscriptions: snapshot.rows, payments: payments.rows });
  const adapter = razorpayBillingAdapter({ keyId: fixture.keyId, secret, webhookSecret, planId: fixture.planId,
    boundary: { http: () => boundedHttp({ base: fixture.origin, allowedHosts: [], token: '',
      headers: { Authorization: `Basic ${Buffer.from(`${fixture.keyId}:${secret}`).toString('base64')}` },
      fixture: { mode: 'local', exactOrigin: fixture.origin } }) } });
  const billing = billingService(db, { mode: config.APP_MODE, adapter: { ...adapter, source: 'fixture', simulate: fixture.simulate } });
  return { billing, fixture };
}
