import { createHash } from 'node:crypto';
import { z } from 'zod';
import { AppError, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { audit, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { plans } from '../../../../../packages/config/src/index.ts';
import { decodeJson } from '../../http/input.ts';
import { paymentId, subscriptionId, validatePaidCoverage, type BillingAdapter, type Subscription } from './contracts.ts';
import { enforceResourceLimits } from './entitlements.ts';

type Saved = { id: string; workspace_id: string; provider_subscription_id: string; provider_plan_id: string; source: string; version: number; operation_id: string; cancel_at_period_end: boolean; state: string; paid_through: Date | null };
const stateOf = (value: Subscription['status']) => value === 'cancelled' || value === 'completed' ? 'canceled' :
  ['pending', 'halted', 'paused'].includes(value) ? 'halted' : value === 'active' ? 'active' : value === 'expired' ? 'expired' : 'pending';
export function billingService(db: Database, options: { mode: 'local' | 'auth-test' | 'live-test' | 'production'; adapter?: BillingAdapter }) {
  const adapter = options.adapter;
  if (options.mode === 'auth-test' && adapter) throw new Error('Billing adapter disabled during authentication testing');
  if (adapter && ((options.mode === 'local') !== (adapter.source === 'fixture'))) throw new Error('Billing adapter/profile mismatch');
  const enabled = () => {
    if (!adapter) throw new AppError('UNAVAILABLE', 'Billing is disabled. No checkout or charge was started.', 503);
    return adapter;
  };
  async function owner(principal: Principal, client: Pick<Database, 'query'> = db, lock = false) {
    const result = await client.query(`SELECT w.id FROM workspaces w JOIN users u ON u.id=w.owner_user_id
      WHERE w.id=$1 AND w.owner_user_id=$2 AND w.state='active' AND u.deleted_at IS NULL ${lock ? 'FOR UPDATE OF w' : ''}`, [principal.workspaceId, principal.userId]);
    if (!result.rowCount) throw new AppError('NOT_FOUND', 'Workspace unavailable.', 404);
  }
  async function saved(principal: Principal, id: string) {
    await owner(principal);
    const result = await db.query<Saved>(`SELECT s.*,o.id AS operation_id FROM subscriptions s
      JOIN billing_operations o ON o.subscription_id=s.id AND o.workspace_id=s.workspace_id AND o.kind='checkout' AND o.state='complete'
      WHERE s.id=$1 AND s.workspace_id=$2 AND s.source=$3`, [id, principal.workspaceId, enabled().source]);
    if (!result.rows[0]) throw new AppError('NOT_FOUND', 'Subscription unavailable.', 404);
    return result.rows[0];
  }
  function checkSubscription(value: Subscription, row: Saved) {
    if (value.id !== row.provider_subscription_id || value.plan_id !== row.provider_plan_id || value.plan_id !== enabled().planId ||
        value.notes.workspace_id !== row.workspace_id || value.notes.operation_id !== row.operation_id) {
      throw new AppError('FORBIDDEN', 'Billing subscription identity or plan mismatch. No access change applied.', 403);
    }
  }
  async function synchronize(principal: Principal, row: Saved, id?: string) {
    const provider = enabled();
    const subscription = await provider.subscription(row.provider_subscription_id);
    checkSubscription(subscription, row);
    const payment = id ? await provider.payment(id) : undefined;
    if (payment && payment.id !== id) throw new AppError('FORBIDDEN', 'Payment identity mismatch.', 403);
    const invoice = payment?.invoice_id ? await provider.invoice(payment.invoice_id) : undefined;
    const refunded = Boolean(payment && (payment.status === 'refunded' || payment.amount_refunded > 0));
    if (refunded && (!invoice || invoice.id !== payment?.invoice_id || invoice.subscription_id !== row.provider_subscription_id || invoice.payment_id !== payment.id)) throw new AppError('FORBIDDEN', 'Refunded payment ownership could not be verified.', 403);
    const coverage = payment && invoice && !refunded ? validatePaidCoverage(subscription, payment, invoice, {
      subscriptionId: row.provider_subscription_id, workspaceId: row.workspace_id, operationId: row.operation_id, planId: provider.planId,
    }) : undefined;
    if (id && !coverage && !refunded) throw new AppError('FORBIDDEN', 'A captured payment linked to a paid subscription invoice is required.', 403);
    return transaction(db, async client => {
      await owner(principal, client, true);
      const current = (await client.query<Saved>('SELECT * FROM subscriptions WHERE id=$1 AND workspace_id=$2 FOR UPDATE', [row.id, row.workspace_id])).rows[0];
      if (!current || current.version !== row.version) throw new AppError('CONFLICT', 'Billing changed during verification. Reconcile current provider state before retrying.', 409);
      if (refunded && payment) {
        const invalidated = await client.query(`UPDATE payments SET state='refunded' WHERE provider_payment_id=$1 AND workspace_id=$2 AND subscription_id=$3 RETURNING provider_payment_id`, [payment.id, row.workspace_id, row.id]);
        if (!invalidated.rowCount) throw new AppError('FORBIDDEN', 'Refund does not match a previously verified payment. Review required.', 403);
        await client.query(`UPDATE subscriptions SET paid_through=(SELECT max(paid_until) FROM payments
          WHERE workspace_id=$1 AND subscription_id=$2 AND state='captured'),state='halted',verified_at=now(),version=version+1
          WHERE id=$2 AND workspace_id=$1`, [row.workspace_id, row.id]);
        await enforceResourceLimits(client, row.workspace_id);
        await audit(client, principal, 'billing.refund_access_review', 'subscription', row.id);
        return { verified: false, mode: options.mode === 'local' ? 'local-simulation' : 'razorpay-test-or-live', notice: 'Authoritative refund detected. This payment no longer grants access; any remaining verified payment coverage is preserved. Refund policy requires owner review before live launch.' };
      }
      if (payment && invoice && coverage) {
        const old = (await client.query<{ workspace_id: string; subscription_id: string; state: string }>('SELECT workspace_id,subscription_id,state FROM payments WHERE provider_payment_id=$1 FOR UPDATE', [payment.id])).rows[0];
        if (old && (old.workspace_id !== row.workspace_id || old.subscription_id !== row.id || old.state === 'refunded')) throw new AppError('FORBIDDEN', 'Payment is already assigned or requires review.', 403);
        await client.query(`INSERT INTO payments(provider_payment_id,workspace_id,subscription_id,amount_paise,currency,state,paid_at,provider_invoice_id,paid_from,paid_until)
          VALUES($1,$2,$3,$4,'INR','captured',$5,$6,$7,$8) ON CONFLICT(provider_payment_id) DO NOTHING`,
          [payment.id, row.workspace_id, row.id, payment.amount, coverage.paidAt, invoice.id, coverage.from, coverage.until]);
      }
      await client.query(`UPDATE subscriptions SET state=$1,paid_through=CASE WHEN $2::timestamptz IS NULL THEN paid_through
        ELSE GREATEST(COALESCE(paid_through,$2::timestamptz),$2::timestamptz) END,verified_at=now(),version=version+1
        WHERE id=$3 AND workspace_id=$4`, [stateOf(subscription.status), coverage?.until ?? null, row.id, row.workspace_id]);
      await enforceResourceLimits(client, row.workspace_id);
      await audit(client, principal, coverage ? 'billing.payment_verified' : 'billing.state_reconciled', 'subscription', row.id);
      return { verified: Boolean(coverage), mode: options.mode === 'local' ? 'local-simulation' : 'razorpay-test-or-live', notice: coverage ? 'Authoritative payment and invoice verified. Paid access ends at the verified invoice period.' : 'Subscription state checked. No new paid period granted.' };
    });
  }
  async function unknown(operationId: string, workspaceId: string) {
    await db.query("UPDATE billing_operations SET state='unknown' WHERE id=$1 AND workspace_id=$2 AND state='reserved'", [operationId, workspaceId]);
  }
  const service = {
    async status(principal: Principal) {
      await owner(principal);
      const subscriptions = await db.query(`SELECT id,state,paid_through,cancel_at_period_end,source FROM subscriptions
        WHERE workspace_id=$1 ORDER BY paid_through DESC NULLS LAST,created_at DESC LIMIT 20`, [principal.workspaceId]);
      const payments = await db.query(`SELECT amount_paise,currency,state,paid_at,paid_until FROM payments
        WHERE workspace_id=$1 ORDER BY paid_at DESC NULLS LAST,provider_payment_id LIMIT 100`, [principal.workspaceId]);
      const unresolved = await db.query("SELECT kind,state FROM billing_operations WHERE workspace_id=$1 AND state IN ('reserved','unknown') ORDER BY created_at LIMIT 20", [principal.workspaceId]);
      return { available: Boolean(adapter), mode: options.mode === 'local' ? 'local-simulation' : 'razorpay', amountPaise: plans.pro.amountPaise,
        currency: 'INR', subscriptions: subscriptions.rows, payments: payments.rows, unresolved: unresolved.rows,
        notice: options.mode === 'local' ? 'Local simulation only. No card, Razorpay account, real checkout or charge.' : 'Live billing requires separate owner approval and verification.' };
    },
    async checkout(principal: Principal) {
      const provider = enabled();
      const preparation = await transaction(db, async client => {
        await owner(principal, client, true);
        const uncertain = await client.query("SELECT id FROM billing_operations WHERE workspace_id=$1 AND kind='checkout' AND state IN ('reserved','unknown') LIMIT 1", [principal.workspaceId]);
        if (uncertain.rowCount) throw new AppError('CONFLICT', 'Checkout creation has an unresolved outcome. Do not create another subscription; reconcile the existing provider operation first.', 409);
        const existing = (await client.query<Saved>(`SELECT * FROM subscriptions WHERE workspace_id=$1 AND source=$2 AND
          (state IN ('pending','halted') OR (paid_through>now() AND state IN ('active','canceled'))) ORDER BY created_at DESC LIMIT 1`, [principal.workspaceId, provider.source])).rows[0];
        if (existing) {
          if (existing.state !== 'pending' || existing.paid_through) throw new AppError('CONFLICT', 'A paid or unresolved subscription already exists. Review billing before starting another checkout.', 409);
          return { existing };
        }
        const op = await client.query("INSERT INTO billing_operations(workspace_id,kind,state,source) VALUES($1,'checkout','reserved',$2) RETURNING id", [principal.workspaceId, provider.source]);
        await audit(client, principal, 'billing.checkout_reserved', 'billing_operation', op.rows[0].id);
        return { operationId: op.rows[0].id as string };
      });
      if (preparation.existing) return { subscriptionId: preparation.existing.id, keyId: provider.keyId, providerSubscriptionId: preparation.existing.provider_subscription_id, mode: options.mode === 'local' ? 'local-simulation' : 'razorpay', amountPaise: plans.pro.amountPaise, currency: 'INR', maximumMonthlyCycles: 120 };
      const operationId = preparation.operationId!;
      try {
        const remote = await provider.create(principal.workspaceId, operationId);
        if (remote.plan_id !== provider.planId || remote.notes.workspace_id !== principal.workspaceId || remote.notes.operation_id !== operationId || !['created','authenticated'].includes(remote.status)) throw new AppError('PROVIDER_ERROR', 'Provider checkout identity, plan or initial state mismatch.', 502);
        const subscription = await transaction(db, async client => {
          await owner(principal, client, true);
          const op = await client.query("SELECT id FROM billing_operations WHERE id=$1 AND workspace_id=$2 AND state='reserved' FOR UPDATE", [operationId, principal.workspaceId]);
          if (!op.rowCount) throw new AppError('CONFLICT', 'Checkout reservation changed.', 409);
          const result = await client.query(`INSERT INTO subscriptions(workspace_id,provider_subscription_id,provider_plan_id,state,source)
            VALUES($1,$2,$3,'pending',$4) RETURNING id`, [principal.workspaceId, remote.id, provider.planId, provider.source]);
          await client.query("UPDATE billing_operations SET state='complete',subscription_id=$1 WHERE id=$2 AND workspace_id=$3", [result.rows[0].id, operationId, principal.workspaceId]);
          await audit(client, principal, 'billing.checkout_created', 'subscription', result.rows[0].id);
          return result.rows[0].id as string;
        });
        return { subscriptionId: subscription, keyId: provider.keyId, providerSubscriptionId: remote.id, mode: options.mode === 'local' ? 'local-simulation' : 'razorpay', amountPaise: plans.pro.amountPaise, currency: 'INR', maximumMonthlyCycles: 120 };
      } catch (error) { await unknown(operationId, principal.workspaceId); throw error; }
    },
    async verify(principal: Principal, input: { subscriptionId: string; paymentId: string; signature: string }) {
      const row = await saved(principal, input.subscriptionId);
      if (!paymentId.safeParse(input.paymentId).success || !enabled().verifyCheckout(input.paymentId, row.provider_subscription_id, input.signature)) throw new AppError('FORBIDDEN', 'Checkout signature invalid. No paid access granted.', 403);
      return synchronize(principal, row, input.paymentId);
    },
    async simulate(principal: Principal, id: string, outcome: 'captured' | 'failed') {
      const provider = enabled();
      if (options.mode !== 'local' || provider.source !== 'fixture' || !provider.simulate) throw new AppError('UNAVAILABLE', 'Local billing simulation is not available in this profile.', 503);
      const row = await saved(principal, id);
      if (row.cancel_at_period_end || row.state === 'canceled') throw new AppError('CONFLICT', 'Subscription cancellation is already scheduled.', 409);
      const result = await provider.simulate(row.provider_subscription_id, outcome);
      if (outcome === 'failed') {
        await synchronize(principal, row);
        return { verified: false, mode: 'local-simulation', notice: 'Simulated payment failed. No new paid period granted.' };
      }
      return service.verify(principal, { subscriptionId: id, paymentId: result.paymentId, signature: result.signature });
    },
    async cancel(principal: Principal, id: string) {
      const provider = enabled();
      const row = await saved(principal, id);
      const op = await transaction(db, async client => {
        await owner(principal, client, true);
        const current = (await client.query<Saved>('SELECT * FROM subscriptions WHERE id=$1 AND workspace_id=$2 FOR UPDATE', [id, principal.workspaceId])).rows[0];
        if (!current) throw new AppError('NOT_FOUND', 'Subscription unavailable.', 404);
        if (current.cancel_at_period_end || current.state === 'canceled') return undefined;
        if (!current.paid_through || current.paid_through.getTime() <= Date.now()) throw new AppError('CONFLICT', 'Cycle-end cancellation requires a paid current period. Resolve pending authorization with the provider.', 409);
        const uncertain = await client.query("SELECT id FROM billing_operations WHERE workspace_id=$1 AND subscription_id=$2 AND kind='cancel' AND state IN ('reserved','unknown')", [principal.workspaceId, id]);
        if (uncertain.rowCount) throw new AppError('CONFLICT', 'Cancellation outcome is unresolved. Check the provider before retrying; no duplicate request was sent.', 409);
        const result = await client.query("INSERT INTO billing_operations(workspace_id,subscription_id,kind,state,source) VALUES($1,$2,'cancel','reserved',$3) RETURNING id", [principal.workspaceId, id, provider.source]);
        return result.rows[0].id as string;
      });
      if (!op) return { cancelAtPeriodEnd: true, notice: 'Cancellation was already recorded; no upstream call repeated.' };
      try {
        const remote = await provider.cancel(row.provider_subscription_id);
        checkSubscription(remote, row);
        if (!['active','pending','halted','cancelled'].includes(remote.status) || !remote.current_end) throw new AppError('PROVIDER_ERROR', 'Cycle-end cancellation could not be confirmed.', 502);
        await transaction(db, async client => {
          await owner(principal, client, true);
          await client.query("UPDATE subscriptions SET cancel_at_period_end=true,version=version+1 WHERE id=$1 AND workspace_id=$2", [id, principal.workspaceId]);
          await client.query("UPDATE billing_operations SET state='complete' WHERE id=$1 AND workspace_id=$2 AND state='reserved'", [op, principal.workspaceId]);
          await audit(client, principal, 'billing.cancel_scheduled', 'subscription', id);
        });
        return { cancelAtPeriodEnd: true, notice: 'Cycle-end cancellation accepted. Paid access remains only through the last verified paid period.' };
      } catch (error) { await unknown(op, principal.workspaceId); throw error; }
    },
    async receiveWebhook(raw: Buffer, signature: string, eventId: string) {
      const provider = enabled();
      if (raw.length > 262144 || !/^[A-Za-z0-9_-]{1,100}$/.test(eventId) || !provider.verifyWebhook(raw, signature)) throw new AppError('FORBIDDEN', 'Webhook signature or event identifier invalid.', 403);
      const parsed = z.object({ event: z.enum(['subscription.authenticated','subscription.activated','subscription.charged','subscription.completed','subscription.updated','subscription.pending','subscription.halted','subscription.cancelled','subscription.paused','subscription.resumed']),
        payload: z.object({ subscription: z.object({ entity: z.object({ id: subscriptionId }) }), payment: z.object({ entity: z.object({ id: paymentId }) }).optional() }),
      }).safeParse(decodeJson(raw, 'application/json'));
      if (!parsed.success || (parsed.data.event === 'subscription.charged' && !parsed.data.payload.payment)) throw new AppError('INVALID_INPUT', 'Unsupported or incomplete billing event.');
      const event = parsed.data;
      const digest = createHash('sha256').update(raw).digest('hex');
      await transaction(db, async client => {
        await client.query(`INSERT INTO billing_events(provider_event_id,event_type,payload_digest,state,provider_subscription_id,provider_payment_id)
          VALUES($1,$2,$3,'pending',$4,$5) ON CONFLICT(provider_event_id) DO NOTHING`, [eventId, event.event, digest, event.payload.subscription.entity.id, event.payload.payment?.entity.id ?? null]);
        const prior = (await client.query('SELECT payload_digest FROM billing_events WHERE provider_event_id=$1', [eventId])).rows[0];
        if (prior?.payload_digest !== digest) throw new AppError('CONFLICT', 'Event identifier was reused with a different payload.', 409);
      });
      const processed = await service.processEvent(eventId);
      return { received: true, processed };
    },
    async processEvent(eventId: string) {
      // Durable lease claim, no pool connection or transaction held over HTTP.
      const claimed = (await db.query(`UPDATE billing_events SET state='processing',processing_started_at=now(),attempt_count=attempt_count+1
        WHERE provider_event_id=$1 AND attempt_count<5 AND (state IN ('pending','error') OR
        (state='processing' AND processing_started_at<now()-interval '1 minute')) RETURNING *`, [eventId])).rows[0];
      if (!claimed) {
        const existing = (await db.query('SELECT state FROM billing_events WHERE provider_event_id=$1', [eventId])).rows[0];
        return existing?.state === 'processed';
      }
      try {
          const event = claimed;
          const row = (await db.query<Saved & { owner_user_id: string; clerk_subject: string }>(`SELECT s.*,o.id AS operation_id,w.owner_user_id,u.clerk_subject
            FROM subscriptions s JOIN workspaces w ON w.id=s.workspace_id JOIN users u ON u.id=w.owner_user_id
            JOIN billing_operations o ON o.subscription_id=s.id AND o.workspace_id=s.workspace_id AND o.kind='checkout' AND o.state='complete'
            WHERE s.provider_subscription_id=$1 AND s.source=$2 AND w.state='active' AND u.deleted_at IS NULL`, [event.provider_subscription_id, enabled().source])).rows[0];
          if (row) await synchronize({ userId: row.owner_user_id, workspaceId: row.workspace_id, subject: row.clerk_subject, authenticatedAt: 0 }, row, event.provider_payment_id ?? undefined);
          const done = await db.query("UPDATE billing_events SET state='processed',processed_at=now(),last_error_code=NULL WHERE provider_event_id=$1 AND state='processing' AND attempt_count=$2", [eventId, event.attempt_count]);
          return Boolean(done.rowCount);
      } catch (error) {
        await db.query("UPDATE billing_events SET state='error',last_error_code=$2 WHERE provider_event_id=$1 AND state='processing' AND attempt_count=$3", [eventId, error instanceof AppError ? error.code : 'UNAVAILABLE', claimed.attempt_count]);
        return false;
      }
    },
    async retryEvents(limit = 20) {
      const bounded = z.number().int().min(1).max(100).parse(limit);
      const events = await db.query("SELECT provider_event_id FROM billing_events WHERE (state IN ('pending','error') OR (state='processing' AND processing_started_at<now()-interval '1 minute')) AND attempt_count<5 ORDER BY received_at,provider_event_id LIMIT $1", [bounded]);
      let processed = 0;
      for (const event of events.rows) if (await service.processEvent(event.provider_event_id)) processed++;
      return { examined: events.rowCount ?? 0, processed };
    },
  };
  return service;
}
