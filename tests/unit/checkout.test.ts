import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openTestSubscriptionCheckout } from '../../apps/web/lib/razorpay.ts';
const preparation = { subscriptionId: '11111111-1111-4111-8111-111111111111', providerSubscriptionId: 'sub_12345678901234', keyId: 'rzp_test_synthetic', mode: 'razorpay' };
const response = { razorpay_subscription_id: preparation.providerSubscriptionId, razorpay_payment_id: 'pay_12345678901234', razorpay_signature: 'a'.repeat(64) };
function loader(result: unknown, dismiss = false) {
  return async () => class {
    constructor(privateOptions: { handler: (value: unknown) => void; modal: { ondismiss: () => void } }) {
      this.open = () => { if (dismiss) privateOptions.modal.ondismiss(); else { privateOptions.handler(result); privateOptions.handler(result); } };
    }
    open: () => void;
  };
}
test('hosted test Checkout verifies the server-known subscription once and never trusts browser success as paid access', async () => {
  let verified = 0;
  await openTestSubscriptionCheckout(preparation, async input => {
    verified++;
    assert.deepEqual(input, { subscriptionId: preparation.subscriptionId, paymentId: response.razorpay_payment_id, signature: response.razorpay_signature });
    return { verified: true };
  }, loader(response));
  assert.equal(verified, 1);
  await assert.rejects(() => openTestSubscriptionCheckout(preparation, async () => ({ verified: false }), loader(response)), /did not grant/);
  await assert.rejects(() => openTestSubscriptionCheckout(preparation, async () => { throw new Error('Server denied verification'); }, loader(response)), /Server denied/);
  await assert.rejects(() => openTestSubscriptionCheckout(preparation, async () => ({ verified: true }), loader(response, true)), /Checkout closed/);
});
test('test Checkout refuses live keys, fixture preparation and mismatched callback identities before verification', async () => {
  let loaded = 0; let verified = 0;
  for (const input of [{ ...preparation, keyId: 'rzp_live_synthetic' }, { ...preparation, mode: 'local-simulation' }, { ...preparation, providerSubscriptionId: '../other' }]) {
    await assert.rejects(() => openTestSubscriptionCheckout(input, async () => ({ verified: true }), async () => { loaded++; return (await loader(response)()); }));
  }
  assert.equal(loaded, 0);
  for (const input of [null, {}, { ...response, razorpay_subscription_id: 'sub_00000000000000' }, { ...response, razorpay_signature: 'forged' }]) {
    await assert.rejects(() => openTestSubscriptionCheckout(preparation, async () => { verified++; return { verified: true }; }, loader(input)), /could not be matched/);
  }
  assert.equal(verified, 0);
});
