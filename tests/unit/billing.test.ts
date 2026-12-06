import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { verifyHmac, razorpayBillingAdapter } from '../../apps/api/src/modules/billing/razorpay.ts';
import { validatePaidCoverage, type Subscription, type Payment, type Invoice } from '../../apps/api/src/modules/billing/contracts.ts';
const now = Date.now();
const seconds = Math.floor(now / 1000);
const workspaceId = randomUUID();
const operationId = randomUUID();
const subscription: Subscription = { id: 'sub_00000000000001', plan_id: 'plan_00000000000001', status: 'active', quantity: 1,
  notes: { workspace_id: workspaceId, operation_id: operationId }, current_start: seconds, current_end: seconds + 30 * 86400 };
const payment: Payment = { id: 'pay_00000000000001', status: 'captured', amount: 99900, currency: 'INR', captured: true, amount_refunded: 0, invoice_id: 'inv_00000000000001', created_at: seconds };
const invoice: Invoice = { id: 'inv_00000000000001', subscription_id: subscription.id, payment_id: payment.id, status: 'paid',
  amount: 99900, amount_paid: 99900, amount_due: 0, currency: 'INR', billing_start: seconds, billing_end: seconds + 30 * 86400, paid_at: seconds };
const expected = { subscriptionId: subscription.id, workspaceId, operationId, planId: subscription.plan_id };
test('billing HMAC requires exact raw bytes, signature format, correct secret and documented payment|server-subscription order', () => {
  const secret = 'fixture-only-signing-secret';
  const raw = Buffer.from('{\n"event":"subscription.charged"}');
  const signature = createHmac('sha256', secret).update(raw).digest('hex');
  assert.equal(verifyHmac(raw, signature, secret), true);
  for (const invalid of [signature.slice(1), 'f'.repeat(64), signature.toUpperCase(), signature + '0', 'not hex']) assert.equal(verifyHmac(raw, invalid, secret), false);
  assert.equal(verifyHmac(Buffer.from('{"event":"subscription.charged"}'), signature, secret), false);
  assert.equal(verifyHmac(raw, signature, secret + 'wrong'), false);
  const adapter = razorpayBillingAdapter({ keyId: 'rzp_test_fixture', secret, webhookSecret: 'separate-fixture-webhook-secret', planId: expected.planId });
  const checkout = createHmac('sha256', secret).update(`${payment.id}|${subscription.id}`).digest('hex');
  assert.equal(adapter.verifyCheckout(payment.id, subscription.id, checkout), true);
  assert.equal(adapter.verifyCheckout(subscription.id, payment.id, checkout), false);
});
test('paid coverage uses invoice period, never unverified future subscription current_end', () => {
  const coverage = validatePaidCoverage({ ...subscription, current_end: seconds + 365 * 86400 }, payment, invoice, expected, now);
  assert.equal(coverage.until.getTime(), invoice.billing_end! * 1000);
});
for (const [field, value] of Object.entries({
  status: 'authorized', amount: 1, currency: 'USD', captured: false, amount_refunded: 1, invoice_id: 'inv_other',
})) test(`billing denies payment mismatch ${field}`, () => {
  assert.throws(() => validatePaidCoverage(subscription, { ...payment, [field]: value }, invoice, expected, now), { code: 'FORBIDDEN' });
});
for (const [field, value] of Object.entries({
  id: 'inv_other', subscription_id: 'sub_other', payment_id: 'pay_other', status: 'partially_paid',
  amount: 1, amount_paid: 1, amount_due: 1, currency: 'USD', billing_start: null, billing_end: null, paid_at: null,
})) test(`billing denies invoice mismatch ${field}`, () => {
  assert.throws(() => validatePaidCoverage(subscription, payment, { ...invoice, [field]: value }, expected, now), { code: 'FORBIDDEN' });
});
test('billing rejects cross-workspace, cross-operation, wrong plan and oversized or future coverage', () => {
  for (const altered of [
    { ...subscription, notes: { ...subscription.notes, workspace_id: randomUUID() } },
    { ...subscription, notes: { ...subscription.notes, operation_id: randomUUID() } },
    { ...subscription, plan_id: 'plan_other' },
  ]) assert.throws(() => validatePaidCoverage(altered, payment, invoice, expected, now), { code: 'FORBIDDEN' });
  for (const altered of [{ ...invoice, billing_end: seconds + 40 * 86400 }, { ...invoice, billing_start: seconds + 600 },
    { ...invoice, billing_end: seconds - 1 }, { ...invoice, paid_at: seconds + 600 }]) {
    assert.throws(() => validatePaidCoverage(subscription, payment, altered, expected, now), { code: 'FORBIDDEN' });
  }
});
