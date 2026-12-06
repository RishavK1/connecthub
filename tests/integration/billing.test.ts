import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { effectivePlan, workspaceService } from '../../apps/api/src/modules/workspaces/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { reconcileOwnerLimits } from '../../apps/api/src/modules/billing/entitlements.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Isolated local Compose database required');
async function harness() {
  const app = await createApplication(config);
  const owner = await provision(app.db, `test:billing:${randomUUID()}`, 'Billing fixture owner');
  const other = await provision(app.db, `test:billing-other:${randomUUID()}`, 'Other');
  return { app, owner, other };
}
test('billing checkout reservation/reuse and authoritative verification: no callback-only upgrade, cross-tenant denial, paid invoice, cancel/repeat and failed renewal preserve paid period', async () => {
  const { app, owner, other } = await harness();
  try {
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, () => app.billing.checkout(owner)));
    assert.ok(outcomes.some(outcome => outcome.status === 'fulfilled'));
    assert.equal(app.billingFixture.calls.filter(call => call.method === 'POST' && call.path === '/v1/subscriptions').length, 1);
    const checkout = await app.billing.checkout(owner);
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'free');
    const simulated = await app.billingFixture.simulate(checkout.providerSubscriptionId, 'captured');
    const input = { subscriptionId: checkout.subscriptionId, paymentId: simulated.paymentId, signature: simulated.signature };
    const calls = app.billingFixture.calls.length;
    await assert.rejects(() => app.billing.verify(other, input), { code: 'NOT_FOUND' });
    await assert.rejects(() => app.billing.verify(owner, { ...input, signature: 'f'.repeat(64) }), { code: 'FORBIDDEN' });
    assert.equal(app.billingFixture.calls.length, calls);
    app.billingFixture.alterPayment(input.paymentId, { amount: 1 });
    await assert.rejects(() => app.billing.verify(owner, input), { code: 'FORBIDDEN' });
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'free');
    app.billingFixture.alterPayment(input.paymentId, { amount: 99900 });
    assert.equal((await app.billing.verify(owner, input)).verified, true);
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'pro');
    const firstPaid = (await app.db.query('SELECT paid_through FROM subscriptions WHERE id=$1', [checkout.subscriptionId])).rows[0].paid_through;
    await app.billing.verify(owner, input);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM payments WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 1);
    await app.billing.simulate(owner, checkout.subscriptionId, 'failed');
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'pro');
    assert.equal((await app.db.query('SELECT paid_through FROM subscriptions WHERE id=$1', [checkout.subscriptionId])).rows[0].paid_through.getTime(), firstPaid.getTime());
    await assert.rejects(() => app.billing.cancel(other, checkout.subscriptionId), { code: 'NOT_FOUND' });
    await app.billing.cancel(owner, checkout.subscriptionId);
    const afterCancel = app.billingFixture.calls.length;
    await app.billing.cancel(owner, checkout.subscriptionId);
    assert.equal(app.billingFixture.calls.length, afterCancel);
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'pro');
    await assert.rejects(() => app.billing.simulate(owner, checkout.subscriptionId, 'captured'), { code: 'CONFLICT' });
    const snapshot = JSON.stringify(await app.billing.status(owner));
    for (const secret of [simulated.signature, 'must-not-return', '"card":', 'customer_email']) assert.ok(!snapshot.includes(secret));
  } finally { await app.close(); }
});
test('billing webhooks: HMAC before JSON, durable dedup/digest mismatch, concurrent receipt, authoritative out-of-order state and bounded retry after outage', async () => {
  const { app, owner } = await harness();
  try {
    const checkout = await app.billing.checkout(owner);
    await assert.rejects(() => app.billing.receiveWebhook(Buffer.from('{not-json'), 'f'.repeat(64), 'invalid'), { code: 'FORBIDDEN' });
    assert.equal((await app.db.query("SELECT provider_event_id FROM billing_events WHERE provider_event_id='invalid'")).rowCount, 0);
    const payment = await app.billingFixture.simulate(checkout.providerSubscriptionId, 'captured');
    const payload = { event: 'subscription.charged', payload: { subscription: { entity: { id: checkout.providerSubscriptionId, notes: { secret: 'must-not-store' } } }, payment: { entity: { id: payment.paymentId, card: 'must-not-store' } } } };
    const signed = app.billingFixture.webhook(payload);
    const id = randomUUID();
    const receipts = await Promise.all(Array.from({ length: 8 }, () => app.billing.receiveWebhook(signed.raw, signed.signature, id)));
    assert.ok(receipts.some(receipt => receipt.processed));
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'pro');
    assert.equal((await app.db.query('SELECT count(*)::int n FROM payments WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 1);
    const calls = app.billingFixture.calls.length;
    assert.equal((await app.billing.receiveWebhook(signed.raw, signed.signature, id)).processed, true);
    assert.equal(app.billingFixture.calls.length, calls);
    const changed = app.billingFixture.webhook({ ...payload, event: 'subscription.activated' });
    await assert.rejects(() => app.billing.receiveWebhook(changed.raw, changed.signature, id), { code: 'CONFLICT' });
    app.billingFixture.alterSubscription(checkout.providerSubscriptionId, { status: 'cancelled' });
    const old = app.billingFixture.webhook({ event: 'subscription.activated', payload: { subscription: { entity: { id: checkout.providerSubscriptionId } } } });
    await app.billing.receiveWebhook(old.raw, old.signature, randomUUID());
    assert.equal((await app.db.query('SELECT state FROM subscriptions WHERE id=$1', [checkout.subscriptionId])).rows[0].state, 'canceled');
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'pro');
    app.billingFixture.setFailure(503);
    const retryId = randomUUID();
    assert.equal((await app.billing.receiveWebhook(old.raw, old.signature, retryId)).processed, false);
    assert.equal((await app.db.query('SELECT state FROM billing_events WHERE provider_event_id=$1', [retryId])).rows[0].state, 'error');
    app.billingFixture.setFailure(0);
    assert.equal(await app.billing.processEvent(retryId), true);
    const eventRow = (await app.db.query('SELECT * FROM billing_events WHERE provider_event_id=$1', [id])).rows[0];
    assert.ok(!JSON.stringify(eventRow).includes('must-not-store'));
    assert.equal(eventRow.attempt_count, 1);
  } finally { await app.close(); }
});
for (const operation of ['checkout','cancel'] as const) test(`billing ambiguous ${operation} is fenced and never automatically replayed`, async () => {
  const { app, owner } = await harness();
  try {
    if (operation === 'checkout') {
      app.billingFixture.setLoseCreateResponse(true);
      await assert.rejects(() => app.billing.checkout(owner), { code: 'PROVIDER_ERROR' });
      app.billingFixture.setLoseCreateResponse(false);
      const calls = app.billingFixture.calls.length;
      await assert.rejects(() => app.billing.checkout(owner), { code: 'CONFLICT' });
      assert.equal(app.billingFixture.calls.length, calls);
    } else {
      const checkout = await app.billing.checkout(owner);
      await app.billing.simulate(owner, checkout.subscriptionId, 'captured');
      app.billingFixture.setLoseCancelResponse(true);
      await assert.rejects(() => app.billing.cancel(owner, checkout.subscriptionId), { code: 'PROVIDER_ERROR' });
      app.billingFixture.setLoseCancelResponse(false);
      const calls = app.billingFixture.calls.length;
      await assert.rejects(() => app.billing.cancel(owner, checkout.subscriptionId), { code: 'CONFLICT' });
      assert.equal(app.billingFixture.calls.length, calls);
      assert.equal(await effectivePlan(app.db, owner.workspaceId), 'pro');
    }
    assert.ok((await app.billing.status(owner)).unresolved.some(op => op.state === 'unknown'));
  } finally { await app.close(); }
});
test('paid period expiry deterministically disables excess resources without deletion or cross-tenant changes; keys enforce downgrade immediately', async () => {
  const { app, owner, other } = await harness();
  try {
    const checkout = await app.billing.checkout(owner);
    await app.billing.simulate(owner, checkout.subscriptionId, 'captured');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [owner.workspaceId])).rows[0].id;
    const otherProject = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [other.workspaceId])).rows[0].id;
    const workspaces = workspaceService(app.db);
    const extra = await workspaces.createProject(owner, 'Extra paid project');
    const keys = keyService(app.db);
    const first = await keys.create(owner, project, { label: 'Keep first', allowWrite: false, expiresInDays: 1 });
    await keys.create(owner, project, { label: 'Keep second', allowWrite: false, expiresInDays: 1 });
    const excess = await keys.create(owner, project, { label: 'Disable third', allowWrite: false, expiresInDays: 1 });
    const otherKey = await keys.create(other, otherProject, { label: 'Other unaffected', allowWrite: false, expiresInDays: 1 });
    const connections = connectionService(config, app.db, app.fixture);
    for (let i = 0; i < 6; i++) await connections.connectFixture(owner, project, `Paid account ${i}`);
    await app.db.query("UPDATE subscriptions SET paid_through=now()-interval '1 second' WHERE id=$1 AND workspace_id=$2", [checkout.subscriptionId, owner.workspaceId]);
    await assert.rejects(() => keys.authenticate(excess.key), { code: 'UNAUTHENTICATED' });
    assert.ok(await keys.authenticate(first.key));
    assert.ok(await keys.authenticate(otherKey.key));
    assert.equal((await app.db.query('SELECT state FROM projects WHERE id=$1', [extra.id])).rows[0].state, 'disabled');
    const states = (await app.db.query('SELECT status,count(*)::int n FROM connected_accounts WHERE workspace_id=$1 GROUP BY status', [owner.workspaceId])).rows;
    assert.equal(states.find(row => row.status === 'active').n, 5);
    assert.equal(states.find(row => row.status === 'disabled').n, 1);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 6);
    await app.db.query("UPDATE subscriptions SET paid_through=now()+interval '1 day' WHERE id=$1", [checkout.subscriptionId]);
    await reconcileOwnerLimits(app.db, owner);
    assert.equal((await app.db.query('SELECT disabled_at IS NOT NULL AS disabled FROM mcp_api_keys WHERE id=$1', [excess.id])).rows[0].disabled, true);
  } finally { await app.close(); }
});
test('authoritatively refunded payment cannot keep granting Pro or be resurrected by an older charged event', async () => {
  const { app, owner } = await harness();
  try {
    const checkout = await app.billing.checkout(owner);
    const payment = await app.billingFixture.simulate(checkout.providerSubscriptionId, 'captured');
    const input = { subscriptionId: checkout.subscriptionId, paymentId: payment.paymentId, signature: payment.signature };
    await app.billing.verify(owner, input);
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'pro');
    app.billingFixture.alterPayment(payment.paymentId, { amount_refunded: 99900, status: 'refunded' });
    assert.equal((await app.billing.verify(owner, input)).verified, false);
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'free');
    const event = app.billingFixture.webhook({ event: 'subscription.charged', payload: {
      subscription: { entity: { id: checkout.providerSubscriptionId } }, payment: { entity: { id: payment.paymentId } },
    } });
    await app.billing.receiveWebhook(event.raw, event.signature, randomUUID());
    assert.equal(await effectivePlan(app.db, owner.workspaceId), 'free');
    assert.equal((await app.db.query('SELECT state FROM payments WHERE provider_payment_id=$1', [payment.paymentId])).rows[0].state, 'refunded');
  } finally { await app.close(); }
});
