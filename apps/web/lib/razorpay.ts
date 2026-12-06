export type CheckoutPreparation = { subscriptionId: string; keyId: string; providerSubscriptionId: string; mode: string };
type CheckoutOptions = { key: string; subscription_id: string; name: string; description: string;
  handler: (response: unknown) => void; modal: { ondismiss: () => void } };
type CheckoutConstructor = new (options: CheckoutOptions) => { open(): void };
declare global { interface Window { Razorpay?: CheckoutConstructor } }
let loading: Promise<CheckoutConstructor> | undefined;
export async function loadRazorpay(): Promise<CheckoutConstructor> {
  if (window.Razorpay) return window.Razorpay;
  if (loading) return loading;
  loading = new Promise((resolve, reject) => {
    const script = document.createElement('script');
    const timeout = setTimeout(() => finish(new Error('Checkout could not load. Check your connection and retry.')), 10000);
    function finish(error?: Error) {
      clearTimeout(timeout); script.onload = null; script.onerror = null;
      if (error || !window.Razorpay) { script.remove(); loading = undefined; reject(error ?? new Error('Checkout unavailable.')); }
      else resolve(window.Razorpay);
    }
    script.src = 'https://checkout.razorpay.com/v1/checkout.js';
    script.async = true;
    script.onload = () => finish();
    script.onerror = () => finish(new Error('Checkout could not load. Check your connection and retry.'));
    document.head.appendChild(script);
  });
  return loading;
}

export async function openTestSubscriptionCheckout(prepared: CheckoutPreparation,
  verify: (input: { subscriptionId: string; paymentId: string; signature: string }) => Promise<{ verified: boolean }>,
  load: () => Promise<CheckoutConstructor> = loadRazorpay) {
  if (prepared.mode !== 'razorpay' || !/^rzp_test_[A-Za-z0-9]{1,80}$/.test(prepared.keyId) ||
      !/^sub_[A-Za-z0-9]{14}$/.test(prepared.providerSubscriptionId) ||
      !/^[a-f0-9-]{36}$/.test(prepared.subscriptionId)) throw new Error('Only a server-prepared test subscription can open Checkout in this build.');
  const Checkout = await load();
  return new Promise<void>((resolve, reject) => {
    let handled = false;
    const checkout = new Checkout({ key: prepared.keyId, subscription_id: prepared.providerSubscriptionId,
      name: 'Pro subscription test', description: 'INR 999 monthly; test mode only; up to 120 monthly cycles',
      handler(response) {
        if (handled) return;
        handled = true;
        const value = response as Record<string, unknown> | null;
        if (!value || value.razorpay_subscription_id !== prepared.providerSubscriptionId ||
          typeof value.razorpay_payment_id !== 'string' || !/^pay_[A-Za-z0-9]{14}$/.test(value.razorpay_payment_id) ||
          typeof value.razorpay_signature !== 'string' || !/^[a-f0-9]{64}$/.test(value.razorpay_signature)) {
          reject(new Error('Checkout response could not be matched. No paid access was granted.')); return;
        }
        // Use the server-known internal subscription, never a client-selected owner.
        void verify({ subscriptionId: prepared.subscriptionId, paymentId: value.razorpay_payment_id, signature: value.razorpay_signature }).then(result => {
          if (result.verified === true) resolve();
          else reject(new Error('Payment did not grant a verified paid period. Review billing status.'));
        }, reject);
      },
      modal: { ondismiss() { if (!handled) { handled = true; reject(new Error('Checkout closed. No payment verification completed; review billing status before retrying.')); } } },
    });
    checkout.open();
  });
}
